import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { parseX509Object, toAbstractText, toPem, type X509Document } from "@pkistudio/x509gadgets";
import { findCertificateRevocation, validateLocalDocuments, verifyDocumentSignature } from "@pkistudio/x509gadgets/validation";
import { Certificate, CertificateRevocationList } from "pkijs";
import { z } from "zod";
import { readAsn1Document } from "./pkistudio.js";
import { encoded, inputFormat, jsonToolResult, outputEncoding } from "./wire.js";

const source = z.object({
  data: z.string().min(1), format: inputFormat.optional(),
  sourceName: z.string().optional().describe("Display name only. No file is read."),
});
const document = source.extend({
  kind: z.enum(["auto", "certificate", "crl"]).optional(),
});

export function readX509(input: z.output<typeof document>): X509Document {
  const parsed = readAsn1Document(input);
  if (parsed.nodes.length !== 1) throw new Error("Supply one certificate or CRL per document.");
  const doc = parseX509Object(parsed.bytes, {
    kind: input.kind === "auto" ? undefined : input.kind, sourceName: input.sourceName,
  });
  doc.format = parsed.format;
  return doc;
}

function certificate(input: z.output<typeof source>) {
  const doc = readX509({ ...input, kind: "certificate" });
  if (doc.kind !== "certificate") throw new Error("Expected an issuer or end-entity certificate.");
  return doc;
}

function describe({ id, kind, sourceName, title }: X509Document) {
  return { id, kind, sourceName, title };
}

function render(value: unknown, encoding?: "hex" | "base64") {
  // Apply the same policy to document, tree, extension and revoked-entry bytes.
  return JSON.parse(JSON.stringify(value, (_, v) =>
    v instanceof Uint8Array ? (encoding ? encoded(v, encoding) : undefined) : v));
}

export function registerX509Tools(server: McpServer) {
  server.registerTool("parse_x509_object", {
    title: "Inspect a certificate or CRL",
    description: "Identify a certificate or CRL, expand DNs, fields, extensions and revoked entries. Abstract Text retains revoked serials. Local parsing only.",
    inputSchema: {
      ...document.shape, includeDer: z.boolean().default(false), derEncoding: outputEncoding.default("hex"),
      includePem: z.boolean().default(false), includeAbstractText: z.boolean().default(false),
      abstractOnly: z.boolean().default(false).describe("Return just the kind and Family comparison text."),
    },
  }, async input => {
    const doc = readX509(input);
    if (input.abstractOnly) return jsonToolResult({ kind: doc.kind, abstractText: toAbstractText(doc) });
    const { pem: _pem, ...fields } = doc;
    return jsonToolResult({
      ...render(fields, input.includeDer ? input.derEncoding : undefined),
      pem: input.includePem ? toPem(doc) : undefined,
      abstractText: input.includeAbstractText ? toAbstractText(doc) : undefined,
    });
  });

  server.registerTool("find_certificate_revocation", {
    title: "Look up a certificate in a local CRL",
    description: "Check the serial number and report issuer mismatch and entry details. This lookup alone cannot establish certificate status.",
    inputSchema: { crl: source, certificate: source, includeDer: z.boolean().default(false), derEncoding: outputEncoding.default("hex") },
  }, async input => {
    const crl = readX509({ ...input.crl, kind: "crl" });
    if (crl.kind !== "crl") throw new Error("Expected a CRL.");
    const cert = certificate(input.certificate);
    const entry = crl.revokedCertificates.find(e => e.serialNumber === cert.serialNumber);
    return jsonToolResult({
      crl: describe(crl), certificate: describe(cert), serialNumber: cert.serialNumber,
      listed: !!entry, issuerMatches: Certificate.fromBER(Uint8Array.from(cert.bytes)).issuer.isEqual(CertificateRevocationList.fromBER(Uint8Array.from(crl.bytes)).issuer),
      entry: entry && render(entry, input.includeDer ? input.derEncoding : undefined),
      result: findCertificateRevocation(crl, cert),
    });
  });

  server.registerTool("verify_x509_signature", {
    title: "Verify a local certificate or CRL signature",
    description: "Verify the document using the supplied issuer certificate. Reports unsupported algorithms separately. Does not build a trust path.",
    inputSchema: { document, issuerCertificate: source },
  }, async input => {
    const doc = readX509(input.document);
    const issuer = certificate(input.issuerCertificate);
    return jsonToolResult({
      document: describe(doc), issuerCertificate: describe(issuer), result: await verifyDocumentSignature(doc, issuer),
    });
  });

  server.registerTool("validate_x509_documents", {
    title: "Validate local certificates and CRLs",
    description: "Check date validity, CRL freshness, issuer candidates, signatures and revocations using only the supplied documents. No network or trust store.",
    inputSchema: {
      documents: z.array(document).min(1), checkDate: z.iso.datetime({ offset: true }).optional().describe("ISO 8601 with a time zone. Defaults to now."),
    },
  }, async input => {
    const docs = input.documents.map(readX509);
    const checkDate = input.checkDate ? new Date(input.checkDate) : new Date();
    return jsonToolResult({
      checkDate, documents: docs.map(describe), results: await validateLocalDocuments(docs, { checkDate }),
    });
  });
}
