import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import derEditor from "@pkistudio/dereditor/core";
import { KeyGadgetsCore as keys } from "@pkistudio/keygadgets";
import { Certificate, PFX, PrivateKeyInfo, PublicKeyInfo } from "pkijs";
import { z } from "zod";
import { decodeInputBytes, oidValue } from "./pkistudio.js";
import { encoded, inputFormat, jsonToolResult, outputEncoding } from "./wire.js";

const source = z.object({ data: z.string().min(1), format: inputFormat.optional() });
type Source = z.output<typeof source>;

function describeDn(bytes: Uint8Array, encoding: "hex" | "base64") {
  const parsed = keys.parseSubjectDn(bytes);
  const root = derEditor.parseInput(bytes).nodes[0];
  let index = 0;
  const rdns = root.children.map(set => set.children.map(attribute => {
    const [oid, value] = attribute.children;
    const semantic = parsed.typesAndValues[index++];
    const block = semantic.value.valueBlock;
    return {
      oid: oidValue(oid), type: derEditor.getTagName(value),
      value: "value" in block && typeof block.value === "string" ? block.value : derEditor.describeValue(value),
      valueHex: Buffer.from(value.valueBytes).toString("hex"),
    };
  }));
  return { subjectDn: keys.subjectDnToString(bytes), rdns, ...encoded(bytes, encoding) };
}

function single(input: Source) {
  const decoded = decodeInputBytes(input.data, input.format);
  const parsed = derEditor.parseInput(decoded.bytes);
  if (parsed.nodes.length !== 1) throw new Error("Expected exactly one key, certificate or PFX.");
  const root = parsed.nodes[0];
  if (!root.constructed || root.tagClass !== 0 || root.tagNumber !== 16) throw new Error("Expected a SEQUENCE.");
  return { ...decoded, children: root.children };
}

function spki(input: Source) {
  const { bytes } = single(input);
  PublicKeyInfo.fromBER(keys.toArrayBuffer(bytes));
  return bytes;
}

const material = source.extend({
  sourceName: z.string().optional().describe("Optional label. The .p12 and .pfx suffixes select PKCS#12."),
  password: z.string().optional().describe("Only used to inspect PKCS#12 contents. Omit for container identification."),
});

async function identify(input: z.output<typeof material>) {
  const label = /-----BEGIN ([^-]+)-----/.exec(input.data)?.[1].toUpperCase();
  const { bytes, format, children } = single(input);
  const meta = { length: bytes.length, sourceFormat: format, sourceName: input.sourceName, label };
  const tags = children.map(c => c.tagClass === 0 ? c.tagNumber : -1);
  if (/\.(pfx|p12)$/i.test(input.sourceName ?? "") || label === "PKCS12" ||
    (tags[0] === 2 && tags[1] === 16 && children[0].valueBytes[0] === 3 && tags[2] !== 4)) {
    PFX.fromBER(keys.toArrayBuffer(bytes));
    const items = input.password === undefined ? undefined :
      await keys.readPkcs12(bytes, input.password, { sourceName: input.sourceName });
    return { ...meta, kind: "pkcs12", keyCount: items?.length,
      entries: items?.map(item => ({ label: item.label, keyInfo: keys.recognizeKeyMaterial(item), hasCertificate: !!item.certificateDer })) };
  }
  if (tags[0] === 16 && tags[1] === 16 && tags[2] === 3) {
    Certificate.fromBER(keys.toArrayBuffer(bytes));
    const publicKeyDer = keys.extractCertificatePublicKey(bytes);
    return { ...meta, kind: "certificate", keyInfo: keys.recognizeKeyMaterial({ publicKeyDer }) };
  }
  if (tags[0] === 16 && tags[1] === 3) {
    PublicKeyInfo.fromBER(keys.toArrayBuffer(bytes));
    return { ...meta, kind: "public-key", keyInfo: keys.recognizeKeyMaterial({ publicKeyDer: bytes }) };
  }
  if (tags[0] === 2 && tags[1] === 16 && tags[2] === 4) {
    PrivateKeyInfo.fromBER(keys.toArrayBuffer(bytes));
    return { ...meta, kind: "private-key", keyInfo: keys.recognizeKeyMaterial({ privateKeyDer: bytes }) };
  }
  // Some PEM labels denote algorithms or encrypted containers outside PKCS#8/SPKI.
  if (label?.endsWith("PRIVATE KEY") || label?.endsWith("PUBLIC KEY")) {
    return { ...meta, kind: label.endsWith("PRIVATE KEY") ? "private-key" : "public-key", identification: "label-only" };
  }
  throw new Error("Unrecognized key, certificate or PKCS#12 structure.");
}

export function registerKeyTools(server: McpServer) {
  server.registerTool("encode_subject_dn", {
    title: "Encode a Subject DN",
    description: "Build an RDNSequence from a comma or slash separated DN and return its DER and attributes.",
    inputSchema: { subjectDn: z.string().min(1), encoding: outputEncoding.default("hex") },
  }, async input => jsonToolResult(describeDn(keys.createSubjectDn(input.subjectDn), input.encoding)));

  server.registerTool("decode_subject_dn", {
    title: "Decode a Subject DN",
    description: "Check one RDNSequence, preserving RDN groups and attribute encodings. Return an escaped DN string.",
    inputSchema: { ...source.shape, encoding: outputEncoding.default("hex") },
  }, async input => jsonToolResult(describeDn(decodeInputBytes(input.data, input.format).bytes, input.encoding)));

  server.registerTool("compare_public_keys", {
    title: "Compare public keys",
    description: "Check two SubjectPublicKeyInfo structures for exact byte equality.",
    inputSchema: { left: source, right: source },
  }, async input => {
    const left = spki(input.left);
    const right = spki(input.right);
    return jsonToolResult({
      matches: await keys.certificateMatchesKey({ publicKeyDer: left }, right, "public-key"),
      left: keys.recognizeKeyMaterial({ publicKeyDer: left }), right: keys.recognizeKeyMaterial({ publicKeyDer: right }),
    });
  });

  server.registerTool("identify_key_material", {
    title: "Identify keys, certificates or PKCS#12",
    description: "Identify each input by label, filename or structure. A private and public key can be recognized together. No private bytes are returned.",
    inputSchema: { ...material.shape, pairedKey: source.optional().describe("Optional opposite key of a PKCS#8/SPKI pair.") },
  }, async input => {
    const first = await identify(input);
    if (!input.pairedKey) return jsonToolResult(first);
    const other = await identify(input.pairedKey);
    const pair = [first.kind, other.kind];
    if (!pair.includes("private-key") || !pair.includes("public-key")) throw new Error("Expected one private and one public key.");
    const [privateKeyDer, publicKeyDer] = (first.kind === "private-key" ? [input, input.pairedKey] : [input.pairedKey, input])
      .map(key => decodeInputBytes(key.data, key.format).bytes);
    return jsonToolResult({ kind: "key-pair", materials: [first, other], keyInfo: keys.recognizeKeyMaterial({ privateKeyDer, publicKeyDer }) });
  });

  const label = z.string().regex(/^[a-z0-9]+(?:[ ._\/-][a-z0-9]+)*$/i);
  server.registerTool("convert_pem", {
    title: "Convert PEM and DER",
    description: "Wrap bytes in PEM or concatenate matching PEM blocks (case-insensitive label). A conversion can return private key material.",
    inputSchema: {
      ...source.shape, to: z.enum(["pem", "der"]), label: label.optional().describe("Required for PEM output. Optional input label filter for DER output."),
      encoding: outputEncoding.default("hex"),
    },
  }, async input => {
    if (input.to === "pem") {
      if (!input.label) throw new Error("PEM output requires a label.");
      const { bytes } = decodeInputBytes(input.data, input.format);
      return jsonToolResult({ length: bytes.length, pem: keys.derToPem(input.label, bytes) });
    }
    return jsonToolResult(encoded(keys.pemToDer(input.data, input.label), input.encoding));
  });
}
