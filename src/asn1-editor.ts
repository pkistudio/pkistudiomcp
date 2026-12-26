import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readElement } from "@pkistudio/asn1radar";
import derEditor, { type DerEditorParsedNode as Node } from "@pkistudio/dereditor/core";
import { z } from "zod";
import { encodeOidBytes } from "./oid.js";
import { loadOidNames, readAsn1Document, serializeNodes } from "./pkistudio.js";
import { encoded, hexBytes, inputFormat, jsonToolResult, oidOptions, outputEncoding, rangeOptions } from "./wire.js";

const tagClass = z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3)]);
const tagNumber = z.number().int().nonnegative().max(2 ** 49 - 1);
const primitive = {
  valueHex: z.string().optional().describe("Raw content. With unusedBits, give only the BIT STRING payload."),
  text: z.string().optional().describe("Universal string, UTCTime, GeneralizedTime or dotted OID."),
  unusedBits: z.number().int().min(0).max(7).optional(),
};
const model = z.object({
  tagClass: tagClass.default(0), tagNumber, constructed: z.boolean().default(false),
  indefinite: z.boolean().default(false), encapsulated: z.boolean().default(false),
  children: z.array(z.unknown()).optional().describe("Recursive node models. Use a full tree, without depth truncation."),
  childrenTruncated: z.number().optional(),
  ...primitive,
});
const target = { nodeId: z.string().min(1) };
const insertion = {
  ...target, node: model.optional(), elementHex: z.string().optional().describe("Exactly one encoded element."),
};
const operation = z.discriminatedUnion("op", [
  z.strictObject({ op: z.literal("setIdentifier"), ...target, tagClass: tagClass.optional(), tagNumber: tagNumber.optional(), indefinite: z.boolean().optional() }),
  z.strictObject({ op: z.literal("setValue"), ...target, ...primitive }),
  z.strictObject({ op: z.literal("insertBefore"), ...insertion }),
  z.strictObject({ op: z.literal("appendChild"), ...insertion }),
  z.strictObject({ op: z.literal("delete"), ...target }),
]);
type Replacement = { valueHex?: string; text?: string; unusedBits?: number };

function checkTime(text: string, utc: boolean) {
  const match = (utc ? /^(\d{2})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(Z|[+-]\d{4})$/
    : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(Z|[+-]\d{4})$/).exec(text);
  if (!match) throw new Error("Expected ASN.1 time with seconds and Z or ±HHMM.");
  let year = Number(match[1]);
  if (utc) year += year < 50 ? 2000 : 1900;
  const [month, day, hour, minute, second] = match.slice(2, 7).map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  const zone = match[7];
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day ||
    hour > 23 || minute > 59 || second > 59 ||
    (zone !== "Z" && (Number(zone.slice(1, 3)) > 23 || Number(zone.slice(3)) > 59))) {
    throw new Error("Invalid ASN.1 date or time.");
  }
}

function content(tag: {tagClass: number; tagNumber: number}, input: Replacement): Uint8Array {
  const { text, valueHex, unusedBits } = input;
  if ((valueHex === undefined) === (text === undefined)) throw new Error("Provide exactly one of text and valueHex.");
  if (unusedBits !== undefined) {
    if (tag.tagClass !== 0 || tag.tagNumber !== 3 || valueHex === undefined) throw new Error("unusedBits requires BIT STRING payload HEX.");
    const bytes = hexBytes(valueHex, true);
    if (!bytes.length && unusedBits) throw new Error("Empty BIT STRING requires zero unused bits.");
    const result = new Uint8Array(1 + bytes.length);
    result[0] = unusedBits;
    result.set(bytes, 1);
    return result;
  }
  if (text === undefined) return hexBytes(valueHex!, true);
  if (tag.tagClass !== 0) throw new Error("Use valueHex for non-universal tags.");
  switch (tag.tagNumber) {
    case 6: return encodeOidBytes(text);
    case 12: case 18: case 19: case 20: case 22: case 23: case 24: return new TextEncoder().encode(text);
    case 30: return Uint8Array.from(Buffer.from(text, "utf16le").swap16());
    default: throw new Error("Use valueHex for this type.");
  }
}

function checkEdited(node: Parameters<typeof derEditor.encodeNode>[0]) {
  if (node.tagClass === 0 && node.tagNumber === 0) throw new Error("EndOfContent is managed by its parent.");
  if (node.indefinite && !node.constructed) throw new Error("Only constructed nodes may use indefinite length.");
  if (node.tagClass !== 0) return;
  if (node.tagNumber === 23 || node.tagNumber === 24) {
    checkTime(new TextDecoder("utf-8", { fatal: true }).decode(node.valueBytes), node.tagNumber === 23);
  }
  if (node.tagNumber === 20 && node.valueBytes.some(b => b > 127)) throw new Error("TeletexString must be ASCII.");
  const bytes = derEditor.encodeNode(node);
  const result = readElement(bytes, { mode: "ber", limits: { maxElementBytes: bytes.length, maxDepth: 128, maxNodes: 100_000, maxTagOctets: 8 } });
  if (result.status !== "complete") {
    throw new Error("Invalid content for tag " + node.tagNumber + ": " + ("code" in result ? result.code : result.status));
  }
}

function fromModel(spec: z.output<typeof model>, depth = 0): Node {
  if (depth > 128 || spec.childrenTruncated) throw new Error("Expected a complete node tree up to depth 128.");
  const children = spec.children?.map(v => fromModel(model.parse(v), depth + 1)) ?? [];
  if (!spec.constructed && children.length && !spec.encapsulated) throw new Error("Primitive node cannot have children.");
  if (spec.encapsulated && (spec.tagClass !== 0 || ![3, 4].includes(spec.tagNumber) || spec.constructed)) {
    throw new Error("Only a primitive BIT or OCTET STRING may encapsulate nested DER.");
  }
  if (spec.constructed && (spec.text !== undefined || spec.unusedBits !== undefined)) throw new Error("Use children on constructed nodes.");
  if (spec.constructed && !spec.children && spec.valueHex) throw new Error("Missing children. Use a nested tree, not flat output.");
  const valueBytes = spec.constructed || (spec.tagClass === 0 && spec.tagNumber === 5 && spec.valueHex === undefined && spec.text === undefined)
    ? new Uint8Array() : content(spec, spec);
  const node = { ...spec, valueBytes, children };
  checkEdited(node);
  return derEditor.parseInput(derEditor.encodeNode(node), { format: "der" }).nodes[0];
}

function locate(nodes: Node[], id: string): { siblings: Node[]; index: number } | undefined {
  for (const [index, node] of nodes.entries()) {
    if (node.id === id) return { siblings: nodes, index };
    const child = locate(node.children, id);
    if (child) return child;
  }
}

function apply(nodes: Node[], edit: z.output<typeof operation>) {
  const location = locate(nodes, edit.nodeId);
  if (!location) throw new Error("Unknown ASN.1 node " + edit.nodeId);
  const { siblings, index } = location;
  const node = siblings[index];
  switch (edit.op) {
    case "delete":
      siblings.splice(index, 1);
      break;
    case "insertBefore":
    case "appendChild": {
      if (!!edit.node === (edit.elementHex !== undefined)) throw new Error("Provide exactly one of node and elementHex.");
      const elements = edit.node ? [fromModel(edit.node)] : derEditor.parseInput(hexBytes(edit.elementHex!), { format: "der" }).nodes;
      if (elements.length !== 1) throw new Error("Expected a single ASN.1 element.");
      if (edit.elementHex !== undefined) checkEdited(elements[0]);
      if (edit.op === "insertBefore") siblings.splice(index, 0, elements[0]);
      else {
        if (!node.constructed) throw new Error("Only constructed nodes accept new children.");
        node.children.push(elements[0]);
      }
      break;
    }
    case "setIdentifier":
      node.tagClass = edit.tagClass ?? node.tagClass;
      node.tagNumber = edit.tagNumber ?? node.tagNumber;
      node.indefinite = edit.indefinite ?? node.indefinite;
      node.encapsulated = false;
      checkEdited(node);
      break;
    case "setValue":
      if (node.constructed) throw new Error("Cannot replace a constructed node's value.");
      node.valueBytes = content(node, edit);
      node.children = [];
      node.encapsulated = false;
      checkEdited(node);
      break;
  }
}

const editSchema = {
  data: z.string().min(1).optional(), format: inputFormat.optional(), ...rangeOptions,
  nodes: z.array(model).min(1).optional().describe("Alternative to data. Use parse_asn1 with includeRawValue and the full nested tree."),
  operations: z.array(operation).max(1024).default([]),
  ...oidOptions, encoding: outputEncoding.default("hex"),
};

export function registerEditorTools(server: McpServer) {
  server.registerTool("edit_asn1", {
    title: "Edit and rebuild ASN.1",
    description: "Rebuild a node model or apply edits sequentially. Depth-first node IDs are reassigned after every operation. Returns the edited document, never changes the source.",
    inputSchema: editSchema,
  }, async input => {
    if (!!input.nodes === (input.data !== undefined)) throw new Error("Supply data or nodes, not both.");
    if (input.nodes && (input.offset !== undefined || input.end !== undefined)) throw new Error("A range requires data.");
    const initial = input.nodes
      ? input.nodes.map(node => fromModel(node))
      : readAsn1Document({ ...input, data: input.data! }).nodes;
    // Each operation sees the same IDs and encapsulated contents as a fresh parse.
    let doc = derEditor.parseInput(derEditor.encodeNodes(initial), { format: "der" });
    for (const edit of input.operations) {
      apply(doc.nodes, edit);
      doc = derEditor.parseInput(derEditor.encodeNodes(doc.nodes), { format: "der" });
    }
    return jsonToolResult({
      ...encoded(doc.bytes, input.encoding),
      nodes: serializeNodes(doc.nodes, { oidNames: input.oidNames, useBuiltInOidNames: input.useBuiltInOidNames, includeRawValue: true }),
    });
  });

  server.registerTool("list_oid_names", {
    title: "List OID names",
    description: "List the bundled DerEditor dictionary, with optional per-request overrides and a dotted prefix filter.",
    inputSchema: { ...oidOptions, prefix: z.string().optional() },
  }, async ({ oidNames, useBuiltInOidNames, prefix }) => jsonToolResult({
    names: Object.fromEntries(Object.entries(loadOidNames(oidNames, useBuiltInOidNames)).filter(([oid]) => !prefix || oid === prefix || oid.startsWith(prefix + "."))),
  }));
}
