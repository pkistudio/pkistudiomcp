import { readFileSync } from "node:fs";
import derEditor, {
  type InputFormat, type ParseOptions, type DerEditorParsedNode, type SerializedNode,
} from "@pkistudio/dereditor/core";
import oidResolver from "@pkistudio/dereditor/oid-resolver";

import { encodeOidBytes, oidFromBytes } from "./oid.js";
import { base64Bytes, hexBytes, oidNames } from "./wire.js";

type OutputEncoding = "hex" | "base64";

export type Asn1Input = ParseOptions & {
  data: string;
  offset?: number;
  end?: number;
  flat?: boolean;
  includeTreeText?: boolean;
};

type NodeInput = Asn1Input & { nodeId: string; encoding?: OutputEncoding };

let startupNames: Readonly<Record<string, string>> | undefined;

export function loadOidNames(extra?: Record<string, string>, useBuiltIn = true): Readonly<Record<string, string>> {
  // Only the process operator can choose a local file. A request can supply
  // a dictionary, but never a path, URL, or executable callback.
  if (!startupNames) {
    const path = process.env.PKISTUDIOMCP_OID_NAMES_PATH;
    startupNames = path ? oidResolver.create(oidNames.parse(JSON.parse(readFileSync(path, "utf8")))).names : oidResolver.names;
  }
  const base = useBuiltIn ? startupNames : {};
  return extra ? { ...base, ...extra } : base;
}

export function decodeInputBytes(data: string, format?: InputFormat) {
  if (format === "hex") return { format: "HEX", bytes: hexBytes(data) };
  if (format === "base64" || format === "headerless-pem") return { format: "headerless PEM", bytes: base64Bytes(data) };
  if (format && format !== "auto") return derEditor.decodeInput(data, { format });
  // Preserve the original detector when it succeeds, including ambiguous
  // inputs. Its auto mode expects a complete ASN.1 document. Ranges and
  // Radar-style input can also contain surrounding bytes or omit padding.
  try {
    return derEditor.decodeInput(data, { format: "auto" });
  } catch (error) {
    if (/^(?:0x|[a-f0-9\s,:-])+$/i.test(data)) return { format: "HEX", bytes: hexBytes(data) };
    if (/^[a-z0-9+/=\s]+$/i.test(data)) return { format: "headerless PEM", bytes: base64Bytes(data) };
    throw error;
  }
}

export function readAsn1Document(input: Asn1Input) {
  const { format, bytes } = decodeInputBytes(input.data, input.format);
  const start = input.offset ?? 0;
  const end = input.end ?? bytes.length;
  if (start < 0 || end <= start || end > bytes.length) throw new Error("Invalid ASN.1 byte range.");
  // Retain physical coordinates instead of rebasing selected nodes to zero.
  const nodes = derEditor.parseElements(bytes, start, end);
  derEditor.flattenNodes(nodes).forEach((node, i) => { node.id = String(i + 1); });
  const original = bytes.subarray(start, end);
  const encodedBytes = derEditor.encodeNodes(nodes);
  const roundTrip = Buffer.from(original).equals(encodedBytes);
  if (input.validateRoundTrip !== false && !roundTrip) throw new Error("The re-encoded DER does not match the original data");
  return { format, nodes, bytes: original, encodedBytes, roundTrip };
}

export function oidValue(node: DerEditorParsedNode) {
  if (node.tagClass !== 0 || node.tagNumber !== 6 || node.constructed) return;
  try {
    return oidFromBytes(node.valueBytes);
  } catch {
    // A structural parse should still allow inspection of malformed bytes.
    return "";
  }
}

export function serializeNodes(nodes: DerEditorParsedNode[], input: ParseOptions = {}) {
  const names = loadOidNames(input.oidNames, input.useBuiltInOidNames);
  const result = derEditor.serializeTree(nodes, {
    ...input, oidNames: names,
    includeHexPreview: input.hexPreviewLength === 0 ? false : input.includeHexPreview,
  });
  function update(node: DerEditorParsedNode, view: SerializedNode) {
    const oid = oidValue(node);
    if (oid !== undefined) {
      view.value = oid || "Invalid OBJECT IDENTIFIER";
      delete view.oidName;
      if (oid && names[oid]) view.oidName = names[oid];
    }
    view.children?.forEach((child, i) => update(node.children[i], child));
  }
  result.forEach((v, i) => update(nodes[i], v));
  return result;
}

function flatten(nodes: SerializedNode[]): SerializedNode[] {
  const out: SerializedNode[] = [];
  function visit({ children, ...item }: SerializedNode) {
    out.push(item);
    children?.forEach(visit);
  }
  nodes.forEach(visit);
  return out;
}

function treeText(nodes: SerializedNode[], raw: DerEditorParsedNode[]) {
  const lines: string[] = [];
  function walk(node: SerializedNode, source: DerEditorParsedNode, depth: number) {
    const indent = "    ".repeat(depth);
    const length = node.indefinite ? "indefinite" : node.length;
    const value = node.constructed ? "" : " " + node.value + (node.oidName ? " (" + node.oidName + ")" : "");
    lines.push(indent + node.tagName + " (" + length + ")" + value);
    if (!node.constructed) {
      const bytes = source.valueBytes;
      for (let i = 0; i < bytes.length; i += 16) {
        const chunk = bytes.subarray(i, i + 16);
        const hex = Array.from(chunk, n => n.toString(16).padStart(2, "0")).join(" ");
        const ascii = Array.from(chunk, n => n >= 32 && n < 127 ? String.fromCharCode(n) : ".").join("");
        lines.push(indent + "    Hex:" + i.toString(16).padStart(6, "0") + "  " + hex.padEnd(47) + "  " + ascii);
      }
    }
    node.children?.forEach((child, i) => walk(child, source.children[i], depth + 1));
    if (node.childrenTruncated) lines.push(indent + "    … " + node.childrenTruncated + " children");
    if (node.indefinite) lines.push(indent + "    EndOfContent");
  }
  nodes.forEach((node, i) => walk(node, raw[i], 0));
  return lines.join("\n");
}

export function parseAsn1(input: Asn1Input) {
  const doc = readAsn1Document(input);
  const views = serializeNodes(doc.nodes, input);
  return {
    format: doc.format, length: doc.bytes.length,
    nodes: input.flat ? flatten(views) : views,
    ...(input.includeTreeText ? { treeText: treeText(views, doc.nodes) } : {}),
    ...(input.validateRoundTrip === false ? { roundTrip: doc.roundTrip } : {}),
  };
}

export function summarizeAsn1(input: Asn1Input & { maxTopLevelNodes?: number }) {
  const doc = readAsn1Document(input);
  const nodes = serializeNodes(doc.nodes, { maxDepth: 1, includeHexPreview: true, hexPreviewLength: 96, oidNames: input.oidNames, useBuiltInOidNames: input.useBuiltInOidNames });
  const flat = flatten(serializeNodes(doc.nodes, { oidNames: input.oidNames, useBuiltInOidNames: input.useBuiltInOidNames }));
  const tagCounts: Record<string, number> = {};
  for (const node of flat) tagCounts[node.tagName] = (tagCounts[node.tagName] ?? 0) + 1;
  return {
    format: doc.format, length: doc.bytes.length,
    topLevelNodeCount: doc.nodes.length, totalNodeCount: flat.length, tagCounts,
    oids: flat.filter(node => node.tagName === "OBJECT IDENTIFIER").map(node => ({ oid: node.value, name: node.oidName ?? "" })),
    topLevelNodes: nodes.slice(0, input.maxTopLevelNodes ?? 10),
  };
}

function selectNode(input: NodeInput) {
  const doc = readAsn1Document(input);
  const node = derEditor.findNodeById(doc.nodes, input.nodeId);
  if (!node) throw new Error("ASN.1 node not found: " + input.nodeId);
  return { node, doc };
}

export function describeNode(input: NodeInput) {
  const { node } = selectNode(input);
  const [view] = serializeNodes([node], input);
  return {
    ...view,
    ...(input.flat ? { flatNodes: flatten([view]) } : {}),
    ...(input.includeTreeText ? { treeText: treeText([view], [node]) } : {}),
  };
}

export function extractAsn1Node(input: NodeInput) {
  const { node, doc } = selectNode(input);
  const bytes = derEditor.encodeNode(node);
  return {
    nodeId: input.nodeId, sourceFormat: doc.format, length: bytes.length,
    encoding: input.encoding ?? "hex", data: encodeOutputBytes(bytes, input.encoding),
    node: serializeNodes([node], { maxDepth: 1, includeHexPreview: true, oidNames: input.oidNames, useBuiltInOidNames: input.useBuiltInOidNames })[0],
  };
}

export function normalizeAsn1Input(input: Asn1Input & { encoding?: OutputEncoding }) {
  const doc = readAsn1Document(input);
  return {
    sourceFormat: doc.format, length: doc.bytes.length, canonicalLength: doc.encodedBytes.length,
    roundTrip: doc.roundTrip, encoding: input.encoding ?? "hex",
    data: encodeOutputBytes(doc.encodedBytes, input.encoding),
  };
}

export function getAsn1NodeValue(input: NodeInput) {
  const { node, doc } = selectNode(input);
  const valueBytes = derEditor.getNodeValueBytes(node);
  return {
    nodeId: input.nodeId, sourceFormat: doc.format, tagName: derEditor.getTagName(node),
    value: oidValue(node) ?? derEditor.describeValue(node), valueLength: valueBytes.length,
    encoding: input.encoding ?? "hex", valueBytes: encodeOutputBytes(valueBytes, input.encoding),
  };
}

export function encodeOidValue(oid: string) {
  const bytes = encodeOidBytes(oid);
  return { oid, valueHex: encodeOutputBytes(bytes), valueBase64: encodeOutputBytes(bytes, "base64") };
}

export function decodeOidValue(input: { value: string; encoding?: OutputEncoding; oidNames?: Record<string, string>; useBuiltInOidNames?: boolean }) {
  const bytes = input.encoding === "base64" ? base64Bytes(input.value) : hexBytes(input.value);
  const oid = oidFromBytes(bytes);
  return { oid, valueHex: encodeOutputBytes(bytes), name: resolveOid(oid, input.oidNames, input.useBuiltInOidNames).name };
}

export function resolveOid(oid: string, extra?: Record<string, string>, useBuiltIn = true) {
  const name = loadOidNames(extra, useBuiltIn)[oid] ?? "";
  return { oid, name, found: Boolean(name) };
}

export function encodeOutputBytes(bytes: Uint8Array, encoding: OutputEncoding = "hex"): string {
  return Buffer.from(bytes).toString(encoding);
}
