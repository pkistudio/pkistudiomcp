import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import derEditor from "@pkistudio/dereditor/core";
import oidResolver from "@pkistudio/dereditor/oid-resolver";
import viewer from "@pkistudio/dereditor/viewer";

import {
  listAsn1DefinitionSifterFeatures,
  siftAsn1DefinitionCandidates,
  siftPkiAsn1DefinitionCandidates,
} from "../dist/asn1-defsifter.js";
import {
  createAsn1Instance,
  listAsn1BuilderFeatures,
  parseAsn1DefinitionTool,
  validateAsn1Schema,
  validateAsn1Instance,
} from "../dist/asn1-builder.js";
import {
  certificateMatchesKey,
  createCsr,
  createSelfSignedCertificate,
  generateKeyPair,
  readPkcs12,
  verifyKeyPair,
  writePkcs12,
} from "../dist/key-material.js";
import { fetchCertificateNetworkResources, parseCertificate } from "../dist/certificates.js";
import { parseAsn1, resolveOid } from "../dist/pkistudio.js";
import { safeFetchBytes } from "../dist/safe-fetch.js";

// Check the JavaScript entry points described in src/types/dereditor.d.ts.
assert.equal(viewer.core, derEditor);
assert.equal(viewer.version, derEditor.VERSION);
assert.equal(viewer.autoInit(), null);
assert.equal(oidResolver.resolve("2.5.4.3"), "commonName");
assert.equal(resolveOid("2.5.4.3").name, oidResolver.resolve("2.5.4.3"));

const parsed = parseAsn1({ data: "3003020101", format: "hex" });
assert.equal(parsed.nodes[0]?.tagName, "SEQUENCE");
assert.equal(resolveOid("1.2.840.113549.1.1.1").found, true);
assert.equal(listAsn1BuilderFeatures().packageName, "@pkistudio/derbuilder");

const builderDefinition = "Example DEFINITIONS ::= BEGIN Person ::= SEQUENCE { name UTF8String, age INTEGER OPTIONAL } END";
const parsedDefinition = parseAsn1DefinitionTool({ definition: builderDefinition });
assert.equal(parsedDefinition.moduleName, "Example");
assert.deepEqual(parsedDefinition.typeNames, ["Person"]);

const invalidSchema = validateAsn1Schema({
  definition: "Broken DEFINITIONS ::= BEGIN Item ::= SEQUENCE { value INTEGER, value UTF8String } END",
});
assert.equal(invalidSchema.hasErrors, true);
assert.equal(invalidSchema.schemaDiagnostics[0]?.code, "duplicate-field");

const invalidInstance = validateAsn1Instance({
  definition: builderDefinition,
  typeName: "Person",
  input: { age: "not an integer" },
});
assert.equal(invalidInstance.hasErrors, true);
assert.equal(invalidInstance.instanceDiagnostics[0]?.code, "missing-field");

const createdInstance = createAsn1Instance({
  definition: builderDefinition,
  typeName: "Person",
  input: { name: "Alice", age: 42 },
  includeDerSummary: true,
});
assert.equal(createdInstance.built, true);
assert.equal(createdInstance.data, "300a0c05416c69636502012a");
assert.equal(createdInstance.derSummary?.topLevelNodes[0]?.tagName, "SEQUENCE");

const sifterFeatures = listAsn1DefinitionSifterFeatures();
assert.equal(sifterFeatures.packageName, "@pkistudio/asn1resolver");
assert.ok(sifterFeatures.pkiProfiles.x509.includes("Certificate"));

const algorithmIdentifier = "300d06092a864886f70d01010b0500";
const pkiSifterReport = await siftPkiAsn1DefinitionCandidates({
  data: algorithmIdentifier,
  format: "hex",
  profiles: ["components"],
  maxResults: 3,
});
assert.equal(pkiSifterReport.roots[0]?.summary.bestCandidate?.typeName, "AlgorithmIdentifier");

const customSifterReport = await siftAsn1DefinitionCandidates({
  data: algorithmIdentifier,
  format: "hex",
  definition: "Custom DEFINITIONS ::= BEGIN AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters NULL OPTIONAL } END",
  includeTypes: ["AlgorithmIdentifier"],
  maxResults: 3,
});
assert.equal(customSifterReport.corpus, "custom-definitions");
assert.equal(customSifterReport.roots[0]?.summary.bestCandidate?.typeName, "AlgorithmIdentifier");

const generated = await generateKeyPair({ algorithm: "rsassa-pkcs1-v1_5-2048", encoding: "base64" });
assert.equal(generated.keyInfo.label, "RSA 2048");

const privateKey = generated.privateKey.data;
const publicKey = generated.publicKey.data;

const verified = await verifyKeyPair({
  privateKey,
  privateKeyFormat: "base64",
  publicKey,
  publicKeyFormat: "base64",
});
assert.equal(verified.matches, true);

const csr = await createCsr({
  privateKey,
  privateKeyFormat: "base64",
  publicKey,
  publicKeyFormat: "base64",
  subjectDn: "CN=example.com, O=Example, C=JP",
  encoding: "base64",
});
assert.ok(csr.length > 0);

const certificate = await createSelfSignedCertificate({
  privateKey,
  privateKeyFormat: "base64",
  publicKey,
  publicKeyFormat: "base64",
  subjectDn: "CN=example.com, O=Example, C=JP",
  validityDays: 30,
  encoding: "base64",
});
assert.ok(certificate.length > 0);

const certificateMatch = await certificateMatchesKey({
  certificate: certificate.data,
  certificateFormat: "base64",
  publicKey,
  publicKeyFormat: "base64",
});
assert.equal(certificateMatch.matches, true);

const parsedCertificate = parseCertificate({ data: certificate.data, format: "base64" });
assert.equal(parsedCertificate.document.root.kind, "certificate");

const networkResources = await fetchCertificateNetworkResources({ data: certificate.data, format: "base64" });
assert.equal(networkResources.fetchedCount, 0);

await assert.rejects(
  safeFetchBytes("http://127.0.0.1/", { timeoutMs: 1000, maxBytes: 1024 }),
  /public IP address/,
);

// Synthetic public certificate. No private key or successful network request is needed.
const fixture = { data: await readFile(new URL("./fixtures/plan-only.pem", import.meta.url), "utf8"), format: "pem" };
const inspection = parseCertificate({ ...fixture, includeDer: true, derEncoding: "base64" });
assert.equal(inspection.x509GadgetsVersion, inspection.certGadgetsVersion);
assert.equal(inspection.document.label, "PKI Studio Offline Test");
assert.equal(inspection.document.root.der.data, fixture.data.split("\n").filter(l => !l.startsWith("---")).join(""));
assert.ok(inspection.document.root.children.find(n => n.kind === "validity").der.length > 0);
assert.equal(inspection.networkResources.length, 4);
assert.deepEqual(inspection.networkPlans.map(p => [p.operation, p.kind, p.url]), [
  ["OCSP.query", "ocsp", "http://example.invalid/status"],
  ["HTTP.fetch", "ca-issuers", "http://127.0.0.1/issuer.der"],
  ["HTTP.fetch", "crl", "http://example.invalid/list"],
  ["HTTP.fetch", "generic", "https://example.invalid/info"],
]);
const summary = parseCertificate({ ...fixture, maxDepth: 0 });
assert.ok(summary.document.root.childrenTruncated > 0);
assert.equal(summary.document.root.der.data, undefined);
assert.deepEqual(summary.networkPlans, inspection.networkPlans);
const ocsp = await fetchCertificateNetworkResources({ ...fixture, resourceKinds: ["ocsp"] });
assert.equal(ocsp.selectedCount, 1);
assert.equal(ocsp.results[0].skipped, true);
const issuer = await fetchCertificateNetworkResources({ ...fixture, urls: ["http://127.0.0.1/issuer.der"] });
assert.equal(issuer.selectedCount, 1);
assert.equal(issuer.fetchedCount, 0);
assert.match(issuer.results[0].error, /public IP address/);
const ignored = await fetchCertificateNetworkResources({ ...fixture, urls: ["https://not-in-certificate.invalid/"] });
assert.equal(ignored.selectedCount, 0);

const pkcs12 = await writePkcs12({
  keys: [
    {
      label: "example",
      privateKey,
      privateKeyFormat: "base64",
      certificate: certificate.data,
      certificateFormat: "base64",
    },
  ],
  password: "secret",
  encoding: "base64",
});
assert.ok(pkcs12.length > 0);

const imported = await readPkcs12({
  data: pkcs12.data,
  password: "secret",
  format: "base64",
});
assert.equal(imported.keyCount, 1);
assert.equal(imported.keys[0]?.label, "example");
await assert.rejects(readPkcs12({ data: pkcs12.data, format: "base64", password: "incorrect" }));

console.log(JSON.stringify({
  asn1: parsed.nodes[0]?.tagName,
  key: generated.keyInfo.label,
  verified: verified.matches,
  csrLength: csr.length,
  certificateMatches: certificateMatch.matches,
  certificateRoot: parsedCertificate.document.root.kind,
  asn1BuilderDer: createdInstance.data,
  asn1SifterBestCandidate: pkiSifterReport.roots[0]?.summary.bestCandidate?.typeName,
  pkcs12Length: pkcs12.length,
  importedKeys: imported.keyCount,
}));
