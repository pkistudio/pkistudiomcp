#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { existsSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { z } from "zod";
import { jsonToolResult, oidOptions, rangeOptions, inputFormat, outputEncoding } from "./wire.js";
import { registerX509Tools } from "./x509.js";
import { registerKeyTools } from "./key-tools.js";
import { registerBuilderTools } from "./builder-tools.js";
import { registerRadarTools } from "./radar-tools.js";
import { registerEditorTools } from "./asn1-editor.js";

import { registerResolverTools, registerSifterTools } from "./asn1-defsifter.js";
import {
  createAsn1Instance,
  listAsn1BuilderFeatures,
  parseAsn1DefinitionTool,
  validateAsn1Schema,
  validateAsn1Instance,
} from "./asn1-builder.js";
import {
  fetchCertificateNetworkResources,
  parseCertificate,
} from "./certificates.js";
import {
  certificateMatchesKey,
  createCsr,
  defaultKeyUsages,
  createSelfSignedCertificate,
  generateKeyPair,
  listSupportedKeyAlgorithms,
  readPkcs12,
  recognizeKeyMaterial,
  verifyKeyPair,
  writePkcs12,
} from "./key-material.js";
import {
  decodeOidValue,
  describeNode,
  encodeOidValue,
  extractAsn1Node,
  getAsn1NodeValue,
  loadOidNames,
  normalizeAsn1Input,
  parseAsn1,
  resolveOid,
  summarizeAsn1,
} from "./pkistudio.js";

const inputFormatSchema = inputFormat.default("auto");
const optionalInputFormatSchema = inputFormat.optional();
const readOptions = { ...rangeOptions, ...oidOptions };

const asn1InputSchema = {
  ...readOptions,
  flat: z.boolean().optional().describe("List nodes in depth-first order."),
  includeTreeText: z.boolean().optional().describe("Include a text tree with value hex dumps."),
  data: z.string().min(1).describe("ASN.1 input as PEM, HEX, base64, DER base64, or text."),
  format: inputFormatSchema,
  maxDepth: z.number().int().min(0).optional().describe("Maximum child depth to include."),
  includeRawValue: z.boolean().optional().describe("Include raw primitive value hex."),
  includeHexPreview: z.boolean().optional().describe("Include compact hex previews for primitive values."),
  hexPreviewLength: z.number().int().nonnegative().optional().describe("Preview length in bytes. Use 0 to omit the preview."),
};

const outputEncodingSchema = outputEncoding.default("hex");
const optionalOutputEncodingSchema = outputEncoding.optional();
const asn1BuilderSchemaModelSchema = z.record(z.string(), z.unknown()).optional().describe("DER Builder Schema Model JSON. Provide this or definition.");
const asn1BuilderDefinitionSchema = z.string().min(1).optional().describe("Supported ASN.1 definition subset text. Provide this or schema.");
const asn1BuilderTypeNameSchema = z.string().min(1).describe("Defined ASN.1 type name to validate or build.");
const signingSubjectSchema = {
  subjectDn: z.string().min(1).optional().describe("Subject DN as text, e.g. CN=example.com, O=Example, C=JP. Omit if using subjectBytes."),
  subjectBytes: z.string().min(1).optional().describe("Existing DER RDNSequence. Provide exactly one of subjectDn or subjectBytes."),
  subjectFormat: optionalInputFormatSchema,
};
const hashAlgorithmSchema = z.enum(["SHA-256", "SHA-384", "SHA-512"]).default("SHA-256").describe("Hash algorithm for signing.");
const keyAlgorithmSchema = z.enum([
  "rsassa-pkcs1-v1_5-2048",
  "rsassa-pkcs1-v1_5-3072",
  "rsassa-pkcs1-v1_5-4096",
  "rsa-pss-2048",
  "rsa-pss-3072",
  "rsa-pss-4096",
  "rsa-oaep-2048",
  "rsa-oaep-3072",
  "rsa-oaep-4096",
  "ecdsa-p-256",
  "ecdsa-p-384",
  "ecdsa-p-521",
  "ecdh-p-256",
  "ecdh-p-384",
  "ecdh-p-521",
  "ed25519",
  "ed448",
  "x25519",
  "x448",
]);
const certificateKeyUsageSchema = z.enum([
  "digitalSignature",
  "nonRepudiation",
  "keyEncipherment",
  "dataEncipherment",
  "keyAgreement",
  "keyCertSign",
  "cRLSign",
  "encipherOnly",
  "decipherOnly",
]);
const certificateNetworkResourceKindSchema = z.enum(["ocsp", "ca-issuers", "crl", "generic"]);

export function createPkiStudioMcpServer(): McpServer {
  const server = new McpServer({
    name: "@pkistudio/pkistudiomcp",
    version: "0.8.0-family.0",
  });

registerPkiStudioPrompts(server);

server.registerTool(
  "parse_asn1",
  {
    title: "Parse ASN.1",
    description: "Parse ASN.1 DER, BER, PEM, HEX, or base64 text and return a JSON tree.",
    inputSchema: asn1InputSchema,
  },
  async (input) => jsonToolResult(parseAsn1(input)),
);

server.registerTool(
  "summarize_asn1",
  {
    title: "Summarize ASN.1",
    description: "Parse ASN.1 input and return a compact summary of tags, OIDs, and top-level nodes.",
    inputSchema: {
      data: asn1InputSchema.data,
      format: inputFormatSchema,
      ...readOptions,
      maxTopLevelNodes: z.number().int().min(1).max(100).default(10),
    },
  },
  async (input) => jsonToolResult(summarizeAsn1(input)),
);

server.registerTool(
  "describe_node",
  {
    title: "Describe ASN.1 Node",
    description: "Describe a parsed ASN.1 node by node id.",
    inputSchema: {
      ...asn1InputSchema,
      nodeId: z.string().min(1).describe("Node id from parse_asn1 output."),
    },
  },
  async (input) => jsonToolResult(describeNode(input)),
);

server.registerTool(
  "extract_asn1_node",
  {
    title: "Extract ASN.1 Node",
    description: "Extract a parsed ASN.1 node and its subtree by node id as DER bytes.",
    inputSchema: {
      ...readOptions,
      data: asn1InputSchema.data,
      nodeId: z.string().min(1).describe("Node id from parse_asn1 output."),
      format: inputFormatSchema,
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(extractAsn1Node(input)),
);

server.registerTool(
  "normalize_asn1_input",
  {
    title: "Normalize ASN.1 Input",
    description: "Decode DER, BER, PEM, HEX, or base64 input and return round-trip re-encoded ASN.1 bytes.",
    inputSchema: {
      ...rangeOptions,
      data: asn1InputSchema.data,
      format: inputFormatSchema,
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(normalizeAsn1Input(input)),
);

server.registerTool(
  "asn1_node_value",
  {
    title: "ASN.1 Node Value",
    description: "Return the decoded display value and raw value bytes for one parsed ASN.1 node.",
    inputSchema: {
      ...readOptions,
      data: asn1InputSchema.data,
      nodeId: z.string().min(1).describe("Node id from parse_asn1 output."),
      format: inputFormatSchema,
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(getAsn1NodeValue(input)),
);

server.registerTool(
  "encode_oid",
  {
    title: "Encode OID",
    description: "Encode an object identifier string into ASN.1 OBJECT IDENTIFIER value bytes.",
    inputSchema: {
      oid: z.string().regex(/^\d+(?:\.\d+)+$/).describe("Object identifier, for example 1.2.840.113549.1.1.11."),
    },
  },
  async ({ oid }) => jsonToolResult(encodeOidValue(oid)),
);

server.registerTool(
  "decode_oid_value",
  {
    title: "Decode OID Value",
    description: "Decode ASN.1 OBJECT IDENTIFIER value bytes into dotted object identifier text.",
    inputSchema: {
      ...oidOptions,
      value: z.string().min(1).describe("ASN.1 OBJECT IDENTIFIER value bytes as HEX or base64."),
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(decodeOidValue(input)),
);

server.registerTool(
  "resolve_oid",
  {
    title: "Resolve OID",
    description: "Resolve an object identifier using the OID names bundled with DerEditor.",
    inputSchema: {
      ...oidOptions,
      oid: z.string().regex(/^\d+(?:\.\d+)+$/).describe("Object identifier, for example 1.2.840.113549.1.1.11."),
    },
  },
  async (input) => jsonToolResult(resolveOid(input.oid, input.oidNames, input.useBuiltInOidNames)),
);

server.registerTool(
  "parse_asn1_definition",
  {
    title: "Parse ASN.1 Definition",
    description: "Parse a supported ASN.1 definition subset into DER Builder Schema Model JSON and return defined type names.",
    inputSchema: {
      definition: z.string().min(1).describe("Supported ASN.1 definition subset text."),
    },
  },
  async (input) => jsonToolResult(parseAsn1DefinitionTool(input)),
);

server.registerTool(
  "validate_asn1_instance",
  {
    title: "Validate ASN.1 Instance",
    description: "Validate JSON instance input against a selected type in a supported ASN.1 definition subset or Schema Model JSON.",
    inputSchema: {
      definition: asn1BuilderDefinitionSchema,
      schema: asn1BuilderSchemaModelSchema,
      typeName: asn1BuilderTypeNameSchema,
      input: z.unknown().describe("JSON instance input for the selected type."),
    },
  },
  async (input) => jsonToolResult(validateAsn1Instance(input)),
);

server.registerTool(
  "validate_asn1_schema",
  {
    title: "Validate ASN.1 Schema",
    description: "Validate a supported ASN.1 definition subset or DER Builder Schema Model JSON and return schema diagnostics.",
    inputSchema: {
      definition: asn1BuilderDefinitionSchema,
      schema: asn1BuilderSchemaModelSchema,
    },
  },
  async (input) => jsonToolResult(validateAsn1Schema(input)),
);

server.registerTool(
  "create_asn1_instance",
  {
    title: "Create ASN.1 Instance",
    description: "Build DER bytes from JSON instance input and a selected type in a supported ASN.1 definition subset or Schema Model JSON.",
    inputSchema: {
      definition: asn1BuilderDefinitionSchema,
      schema: asn1BuilderSchemaModelSchema,
      typeName: asn1BuilderTypeNameSchema,
      input: z.unknown().describe("JSON instance input for the selected type."),
      encoding: outputEncodingSchema,
      includeDerSummary: z.boolean().default(false).describe("Include a compact parse summary of the generated DER."),
    },
  },
  async (input) => jsonToolResult(createAsn1Instance(input)),
);

server.registerTool(
  "list_asn1_builder_features",
  {
    title: "List ASN.1 Builder Features",
    description: "List the supported DER Builder subset, JSON input shapes, and known limitations.",
    inputSchema: {},
  },
  async () => jsonToolResult(listAsn1BuilderFeatures()),
);

registerSifterTools(server);

server.registerTool(
  "recognize_key_material",
  {
    title: "Recognize Key Material",
    description: "Recognize a PKCS#8 private key or SPKI public key and return its key family, label, and capabilities.",
    inputSchema: {
      data: z.string().min(1).describe("PKCS#8 private key or SPKI public key as DER, PEM, HEX, or base64 text."),
      kind: z.enum(["private", "public"]).describe("Whether data is a PKCS#8 private key or SPKI public key."),
      format: inputFormatSchema,
    },
  },
  async (input) => jsonToolResult(recognizeKeyMaterial(input)),
);

server.registerTool(
  "list_supported_key_algorithms",
  {
    title: "List Supported Key Algorithms",
    description: "List WebCrypto key pair algorithms supported by this runtime for key generation.",
    inputSchema: {},
  },
  async () => jsonToolResult(await listSupportedKeyAlgorithms()),
);

server.registerTool(
  "generate_key_pair",
  {
    title: "Generate Key Pair",
    description: "Generate a key pair and return the private key as PKCS#8 DER and public key as SPKI DER.",
    inputSchema: {
      algorithm: keyAlgorithmSchema.describe("Algorithm id from list_supported_key_algorithms, for example rsassa-pkcs1-v1_5-2048 or ecdsa-p-256."),
      label: z.string().optional().describe("Optional friendly label to include in the response."),
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(await generateKeyPair(input)),
);

server.registerTool(
  "verify_key_pair",
  {
    title: "Verify Key Pair",
    description: "Verify that a PKCS#8 private key matches an SPKI public key by signing and verifying sample data.",
    inputSchema: {
      privateKey: z.string().min(1).describe("PKCS#8 private key as DER, PEM, HEX, or base64 text."),
      privateKeyFormat: optionalInputFormatSchema,
      publicKey: z.string().min(1).describe("SPKI public key as DER, PEM, HEX, or base64 text."),
      publicKeyFormat: optionalInputFormatSchema,
    },
  },
  async (input) => jsonToolResult(await verifyKeyPair(input)),
);

server.registerTool(
  "certificate_matches_key",
  {
    title: "Certificate Matches Key",
    description: "Check whether an X.509 certificate public key matches supplied public key bytes or a PKCS#8 private key.",
    inputSchema: {
      certificate: z.string().min(1).describe("X.509 certificate as DER, PEM, HEX, or base64 text."),
      certificateFormat: optionalInputFormatSchema,
      privateKey: z.string().min(1).optional().describe("PKCS#8 private key as DER, PEM, HEX, or base64 text."),
      privateKeyFormat: optionalInputFormatSchema,
      publicKey: z.string().min(1).optional().describe("SPKI public key as DER, PEM, HEX, or base64 text."),
      publicKeyFormat: optionalInputFormatSchema,
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(await certificateMatchesKey(input)),
);

server.registerTool(
  "parse_certificate",
  {
    title: "Parse Certificate",
    description: "Parse an X.509 certificate with X.509 Gadgets and return its structure, details, and CDP/AIA/OCSP resource plans without network access.",
    inputSchema: {
      data: z.string().min(1).describe("X.509 certificate as DER, PEM, HEX, or base64 text."),
      format: inputFormatSchema,
      sourceName: z.string().optional().describe("Optional source filename or label."),
      maxDepth: z.number().int().min(0).max(32).optional().describe("Maximum certificate tree depth to include."),
      includeDer: z.boolean().optional().describe("Include full DER bytes for certificate tree nodes."),
      derEncoding: optionalOutputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(parseCertificate(input)),
);

server.registerTool(
  "fetch_certificate_network_resources",
  {
    title: "Fetch Certificate Network Resources",
    description: "Fetch HTTP(S) CDP/AIA/OCSP-related resources discovered in an X.509 certificate. Parsing itself is local; this tool performs external network access.",
    inputSchema: {
      data: z.string().min(1).describe("X.509 certificate as DER, PEM, HEX, or base64 text."),
      format: inputFormatSchema,
      sourceName: z.string().optional().describe("Optional source filename or label."),
      resourceKinds: z.array(certificateNetworkResourceKindSchema).optional().describe("Limit fetched resources to selected kinds."),
      urls: z.array(z.string().url()).optional().describe("Limit fetching to specific URLs discovered in the certificate."),
      timeoutMs: z.number().int().min(100).max(60000).optional().describe("Per-resource network timeout in milliseconds."),
      maxBytes: z.number().int().min(1).max(10485760).optional().describe("Maximum response bytes per resource."),
      maxResources: z.number().int().min(1).max(50).optional().describe("Maximum number of resources to fetch."),
      encoding: optionalOutputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(await fetchCertificateNetworkResources(input)),
);

server.registerTool(
  "create_csr",
  {
    title: "Create CSR",
    description: "Create a PKCS#10 certificate signing request from a PKCS#8 private key, SPKI public key, and subject DN.",
    inputSchema: {
      privateKey: z.string().min(1).describe("PKCS#8 private key as DER, PEM, HEX, or base64 text."),
      privateKeyFormat: optionalInputFormatSchema,
      publicKey: z.string().min(1).describe("SPKI public key as DER, PEM, HEX, or base64 text."),
      publicKeyFormat: optionalInputFormatSchema,
      ...signingSubjectSchema,
      hashAlgorithm: hashAlgorithmSchema,
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(await createCsr(input)),
);

server.registerTool(
  "create_self_signed_certificate",
  {
    title: "Create Self-Signed Certificate",
    description: "Create a self-signed X.509 certificate from a PKCS#8 private key, SPKI public key, and subject DN.",
    inputSchema: {
      privateKey: z.string().min(1).describe("PKCS#8 private key as DER, PEM, HEX, or base64 text."),
      privateKeyFormat: optionalInputFormatSchema,
      publicKey: z.string().min(1).describe("SPKI public key as DER, PEM, HEX, or base64 text."),
      publicKeyFormat: optionalInputFormatSchema,
      ...signingSubjectSchema,
      hashAlgorithm: hashAlgorithmSchema,
      validityDays: z.number().int().min(1).max(36500).default(365).describe("Certificate validity period in days."),
      keyUsages: z.array(certificateKeyUsageSchema).default(certificateKeyUsageSchema.array().parse(defaultKeyUsages)),
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(await createSelfSignedCertificate(input)),
);

server.registerTool(
  "read_pkcs12",
  {
    title: "Read PKCS#12",
    description: "Read PKCS#12/PFX data and return contained private keys, public keys, and certificates.",
    inputSchema: {
      data: z.string().min(1).describe("PKCS#12/PFX bytes as DER, HEX, or base64 text."),
      password: z.string().describe("PKCS#12 password."),
      format: inputFormatSchema,
      sourceName: z.string().optional().describe("Optional source filename to include in output metadata."),
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(await readPkcs12(input)),
);

server.registerTool(
  "write_pkcs12",
  {
    title: "Write PKCS#12",
    description: "Create PKCS#12/PFX data from one or more private keys and optional X.509 certificates.",
    inputSchema: {
      keys: z.array(z.object({
        label: z.string().optional().describe("Optional friendly name for the key bag."),
        privateKey: z.string().min(1).describe("PKCS#8 private key as DER, PEM, HEX, or base64 text."),
        privateKeyFormat: optionalInputFormatSchema,
        certificate: z.string().min(1).optional().describe("Optional X.509 certificate as DER, PEM, HEX, or base64 text."),
        certificateFormat: optionalInputFormatSchema,
      })).min(1),
      password: z.string().describe("Password to protect the PKCS#12 output."),
      encoding: outputEncodingSchema,
    },
  },
  async (input) => jsonToolResult(await writePkcs12(input)),
);

  registerEditorTools(server);
  registerX509Tools(server);
  registerKeyTools(server);
  registerBuilderTools(server);
  registerResolverTools(server);
  registerRadarTools(server);
  return server;
}

function registerPkiStudioPrompts(server: McpServer): void {
  server.registerPrompt(
    "inspect_certificate",
    {
      title: "Inspect Certificate",
      description: "Guide an assistant through local X.509 certificate inspection, optional ASN.1 review, and optional network resource fetching.",
      argsSchema: {
        includeAsn1Structure: z.string().optional().describe("Set to true when the user wants the ASN.1 tree or DER structure included."),
        allowNetworkFetches: z.string().optional().describe("Set to true only when the user explicitly allows fetching CDP/AIA/OCSP resources."),
      },
    },
    async ({ includeAsn1Structure, allowNetworkFetches }) => promptResult([
      "Inspect the supplied X.509 certificate with PKI Studio MCP.",
      "Use parse_certificate first and summarize issuer, subject, serial number, validity, public key, signature algorithm, extensions, and any CDP/AIA/OCSP plans.",
      includeAsn1Structure === "true"
        ? "Also use parse_asn1 or summarize_asn1 to explain the DER structure and important OIDs."
        : "Use ASN.1 tools only if the user asks for low-level DER details or if certificate parsing needs clarification.",
      allowNetworkFetches === "true"
        ? "The user allowed network access, so fetch_certificate_network_resources may be used for certificate-related HTTP(S) resources when useful."
        : "Do not call fetch_certificate_network_resources unless the user explicitly asks for external network retrieval.",
      "Call out any uncertainty, parsing errors, unusual extensions, weak algorithms, expired validity, or key usage mismatches.",
    ]),
  );

  server.registerPrompt(
    "compare_certificate_and_key",
    {
      title: "Compare Certificate And Key",
      description: "Guide an assistant through checking whether a certificate matches a private key or public key.",
      argsSchema: {
        keyKind: z.string().optional().describe("Expected key material kind, such as private, public, or unknown."),
      },
    },
    async ({ keyKind }) => promptResult([
      "Compare the supplied certificate with the supplied key material using PKI Studio MCP.",
      keyKind ? `The user described the key material as ${keyKind}.` : "If the key type is unclear, recognize the key material before comparing it.",
      "Use certificate_matches_key for the certificate-to-key comparison.",
      "Use recognize_key_material to explain the key family, label, and capabilities when useful.",
      "Use verify_key_pair only when both a PKCS#8 private key and an SPKI public key are provided.",
      "Return a concise match result, then explain the evidence and any format or parsing problems.",
    ]),
  );

  server.registerPrompt(
    "analyze_pkcs12",
    {
      title: "Analyze PKCS#12",
      description: "Guide an assistant through reading and summarizing a PKCS#12/PFX bundle.",
      argsSchema: {
        includeCertificateDetails: z.string().optional().describe("Set to true when certificates inside the PFX should be parsed in detail."),
        verifyMatches: z.string().optional().describe("Set to true when contained certificates and keys should be checked for matches."),
      },
    },
    async ({ includeCertificateDetails, verifyMatches }) => promptResult([
      "Analyze the supplied PKCS#12/PFX data using PKI Studio MCP.",
      "Use read_pkcs12 first and list contained private keys, public keys, certificates, labels, and counts.",
      includeCertificateDetails === "true"
        ? "Parse contained certificates with parse_certificate and summarize their subjects, issuers, validity, and extensions."
        : "Parse contained certificates only when the user asks for certificate-level details.",
      verifyMatches === "true"
        ? "Use certificate_matches_key to check whether contained certificates match contained private keys or public keys."
        : "Do not run extra matching checks unless the user asks for relationship verification.",
      "Avoid exposing sensitive key bytes in the final answer unless the user explicitly requests exported material.",
    ]),
  );
}

function promptResult(lines: string[]) {
  return {
    messages: [
      {
        role: "user" as const,
        content: {
          type: "text" as const,
          text: lines.join("\n"),
        },
      },
    ],
  };
}

async function main(): Promise<void> {
  loadOidNames();
  const server = createPkiStudioMcpServer();
  await server.connect(new StdioServerTransport());
}

// npm invokes the package through a .bin symlink on Unix. Node resolves the module URL.
if (process.argv[1] && existsSync(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.stack || error.message : String(error);
    console.error(message);
    process.exit(1);
  });
}
