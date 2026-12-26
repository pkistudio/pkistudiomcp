import { checkRadar } from "./radar-client.mjs";
import { createInstance, parseAsn1Definition } from "@pkistudio/derbuilder/core";
import assert from "node:assert/strict";
import { Certificate, CertificateRevocationList, CertificationRequest, Extension, Extensions, RevokedCertificate, Time } from "pkijs";

const hex = data => ({ data, format: "hex" });
const b64 = data => ({ data, format: "base64" });
const der = obj => Buffer.from(obj.toSchema().toBER(false)).toString("hex");
const flatten = node => [node, ...node.children.flatMap(flatten)];

async function editor({ call, rejects, mark }) {
  const doc = hex("300302012a");
  const edit = operations => call("edit_asn1", { ...doc, operations });
  assert.equal((await edit([
    { op: "setIdentifier", nodeId: "2", tagClass: 2, tagNumber: 32 },
    { op: "setIdentifier", nodeId: "1", indefinite: true },
  ])).data, "30809f20012a0000");
  await rejects("edit_asn1", { ...doc, operations: [{ op: "setIdentifier", nodeId: "2", tagNumber: 5 }] });
  await rejects("edit_asn1", { ...doc, operations: [{ op: "setIdentifier", nodeId: "2", indefinite: true }] });
  mark("E01");
  const changed = await call("edit_asn1", {
    ...hex("0c000302000006012a0400"), operations: [
      { op: "setValue", nodeId: "1", text: "あ" },
      { op: "setValue", nodeId: "2", valueHex: "a0", unusedBits: 5 },
      { op: "setValue", nodeId: "3", text: "2.999.3" },
      { op: "setValue", nodeId: "4", valueHex: "ff" },
    ],
  });
  assert.equal(changed.data, "0c03e38182030205a006038837030401ff");
  const timeNode = { tagNumber: 24, text: "20240229120000Z" };
  assert.ok((await call("edit_asn1", { nodes: [timeNode] })).data.startsWith("180f"));
  await rejects("edit_asn1", { nodes: [{ ...timeNode, text: "20230229120000Z" }] });
  mark("E02");
  const inserted = await edit([
    { op: "insertBefore", nodeId: "2", elementHex: "0500" },
    { op: "appendChild", nodeId: "1", node: { tagNumber: 12, text: "A" } },
    { op: "delete", nodeId: "3" },
  ]);
  assert.equal(inserted.data, "300505000c0141");
  assert.equal(inserted.nodes[0].children.at(-1).id, "3");
  await rejects("edit_asn1", { ...doc, operations: [{ op: "insertBefore", nodeId: "2", elementHex: "05000500" }] });
  await rejects("edit_asn1", { ...doc, operations: [{ op: "appendChild", nodeId: "1", elementHex: "0501ff" }] });
  mark("E03");
  const nodes = [...inserted.nodes, ...changed.nodes];
  nodes[0].children[1].valueHex = "4243";
  assert.equal((await call("edit_asn1", { nodes })).data, "300605000c024243" + changed.data);
  const embedded = await call("parse_asn1", { ...hex("04053003020100"), includeRawValue: true });
  embedded.nodes[0].children[0].children[0].valueHex = "7f";
  assert.equal((await call("edit_asn1", { nodes: embedded.nodes })).data, "0405300302017f");
  mark("E04");
  const range = { ...hex("ff30810302012aff"), offset: 1, end: 7 };
  await rejects("normalize_asn1_input", range);
  const normalized = await call("normalize_asn1_input", { ...range, validateRoundTrip: false });
  assert.equal(normalized.roundTrip, false);
  assert.equal(normalized.data, doc.data);
  assert.equal((await call("parse_asn1", { ...range, validateRoundTrip: false })).nodes[0].start, 1);
  mark("E05");
  const oidNames = { "2.999.3": "custom", "2.5.4.3": "alternate" };
  const names = (await call("list_oid_names", { oidNames })).names;
  assert.ok(Object.keys(names).length > 900);
  assert.equal(names["2.5.4.3"], "alternate");
  assert.notEqual((await call("resolve_oid", { oid: "2.5.4.3" })).name, "alternate");
  const oid = hex("30050603883703");
  const described = await call("describe_node", { ...oid, nodeId: "1", oidNames, includeTreeText: true, flat: true, hexPreviewLength: 5000 });
  assert.equal(described.children[0].oidName, "custom");
  assert.equal((await call("resolve_oid", { oid: "2.5.4.3", useBuiltInOidNames: false })).found, false);
  assert.deepEqual((await call("list_oid_names", { oidNames, useBuiltInOidNames: false })).names, oidNames);
  mark("E06");
  assert.deepEqual(described.flatNodes.map(n => n.tagNumber), [16, 6]);
  assert.equal((await call("describe_node", { ...doc, nodeId: "1", maxDepth: 0 })).childrenTruncated, 1);
  assert.equal((await call("parse_asn1", { ...doc, flat: true })).nodes.length, 2);
  assert.equal((await call("describe_node", { ...doc, nodeId: "2", hexPreviewLength: 0 })).hexPreview, undefined);
  mark("E07");
  assert.match(described.treeText, /SEQUENCE[\s\S]*2\.999\.3 \(custom\)[\s\S]*88 37 03/);
  mark("E08");
  for (const value of ["2.999.3", "1.39.0", "0.0", "2.48.1", "2.999999999999999999999999.123456789012345678901234567890"]) {
    const { valueHex } = await call("encode_oid", { oid: value });
    assert.equal((await call("decode_oid_value", { value: valueHex })).oid, value);
    if (value === "2.999.3") assert.equal(valueHex, "883703");
  }
  assert.equal(described.children[0].value, "2.999.3");
  await rejects("encode_oid", { oid: "1.40.1" });
  await rejects("decode_oid_value", { value: "8001" });
  mark("R28");
  for (const data of ["0x30:03-02,01 2a", "30 03 02 01 2A"]) {
    assert.equal((await call("normalize_asn1_input", hex(data))).data, doc.data);
  }
  assert.equal((await call("normalize_asn1_input", b64("MAMCASo"))).data, doc.data);
  for (const data of ["0x30:03,02-01 2a", "MAMCASo"]) {
    assert.equal((await call("normalize_asn1_input", { data })).data, doc.data);
  }
  mark("R34");
}

async function keyMaterial({ call, rejects, mark, keys, cert, pfx, password, certificate }) {
  const dn = await call("encode_subject_dn", { subjectDn: "/C=JP/O=Example/CN=Test" });
  assert.equal(dn.rdns.flat().length, 3);
  mark("K01");
  const decoded = await call("decode_subject_dn", hex(dn.data));
  assert.equal(decoded.subjectDn, "C=JP, O=Example, CN=Test");
  assert.equal(decoded.rdns.flat()[0].oid, "2.5.4.3");
  await rejects("decode_subject_dn", hex(dn.data + "0500"));
  mark("K02");
  // Separate SETs and a PrintableString CN. Check that issuance preserves the input DER.
  const subjectBytes = "301c310b3009060355040613024a50310d300b0603550403130454657374";
  const issue = { ...keys, subjectBytes, subjectFormat: "hex" };
  const csr = await call("create_csr", issue);
  const signed = await call("create_self_signed_certificate", { ...issue, keyUsages: ["digitalSignature"] });
  assert.equal(der(CertificationRequest.fromBER(Buffer.from(csr.data, "hex")).subject), subjectBytes);
  assert.equal(der(Certificate.fromBER(Buffer.from(signed.data, "hex")).subject), subjectBytes);
  await rejects("create_csr", { ...issue, subjectDn: "CN=ambiguous" });
  mark("K03");
  const left = b64(keys.publicKey);
  assert.equal((await call("compare_public_keys", { left, right: left })).matches, true);
  const other = await call("generate_key_pair", { algorithm: "ecdsa-p-256" });
  assert.equal((await call("compare_public_keys", { left, right: hex(other.publicKey.data) })).matches, false);
  await rejects("compare_public_keys", { left, right: cert });
  mark("K05");
  const priv = b64(keys.privateKey);
  for (const [input, kind] of [[left, "public-key"], [priv, "private-key"], [cert, "certificate"], [{ ...priv, pairedKey: left }, "key-pair"]]) {
    assert.equal((await call("identify_key_material", input)).kind, kind);
  }
  const identified = await call("identify_key_material", { ...b64(pfx.data), sourceName: "example.pfx", password });
  assert.equal(identified.kind, "pkcs12");
  assert.equal(identified.keyCount, 1);
  assert.ok(!JSON.stringify(identified).includes(keys.privateKey));
  mark("K06");
  const asPem = async (input, label) => (await call("convert_pem", { ...input, to: "pem", label })).pem;
  const publicPem = await asPem(left, "PUBLIC KEY");
  assert.equal((await call("identify_key_material", { data: publicPem })).kind, "public-key");
  const request = await asPem(hex(csr.data), "CERTIFICATE REQUEST");
  assert.equal((await call("convert_pem", { data: request + publicPem + request, to: "der", label: "certificate request" })).data, csr.data.repeat(2));
  await rejects("convert_pem", { to: "der", data: publicPem, label: "PRIVATE KEY" });
  mark("K07");
  const catalog = await call("list_supported_key_algorithms");
  assert.equal(catalog.candidates.length, 19);
  assert.deepEqual(catalog.keyUsages.map(k => k.bit), [0,1,2,3,4,5,6,7,8]);
  assert.deepEqual(catalog.keyUsages.filter(k => k.defaultChecked).map(k => k.id), ["keyCertSign", "cRLSign"]);
  mark("K08");
  const usage = bytes => Buffer.from(Certificate.fromBER(bytes).extensions.find(e => e.extnID === "2.5.29.15").parsedValue.valueBlock.valueHexView).toString("hex");
  assert.deepEqual(certificate.keyUsages, ["keyCertSign", "cRLSign"]);
  assert.equal(usage(Buffer.from(cert.data, "base64")), "06");
  assert.equal(usage(Buffer.from(signed.data, "hex")), "80");
  mark("K13");
  return { csr: hex(csr.data), otherCert: hex(signed.data) };
}

// Generate a local CRL for the ephemeral self-signed certificate. No test keys are persisted.
async function x509({ call, rejects, mark, keys, cert, otherCert }) {
  const ca = Certificate.fromBER(Buffer.from(cert.data, "base64"));
  const signer = await crypto.subtle.importKey("pkcs8", Buffer.from(keys.privateKey, "base64"), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const time = days => new Time({ type: 0, value: new Date(Date.now() + days * 86400000) });
  const makeCrl = async withDates => {
    const list = new CertificateRevocationList({ version: 1, issuer: ca.subject, thisUpdate: time(-1) });
    if (withDates) {
      list.nextUpdate = time(1);
      list.revokedCertificates = [new RevokedCertificate({
        userCertificate: ca.serialNumber, revocationDate: time(-1),
        crlEntryExtensions: new Extensions({ extensions: [new Extension({ extnID: "2.5.29.21", extnValue: Uint8Array.of(10,1,1).buffer })] }),
      })];
    }
    await list.sign(signer, "SHA-256");
    return hex(der(list));
  };
  const crl = await makeCrl(true);
  const empty = await makeCrl(false);
  const options = { includeDer: true, includePem: true, includeAbstractText: true };
  const parsed = await call("parse_x509_object", { ...crl, ...options });
  assert.equal(parsed.kind, "crl");
  assert.equal(parsed.validdays, 2);
  await rejects("parse_x509_object", { ...crl, kind: "certificate" });
  await rejects("parse_x509_object", hex(crl.data.repeat(2)));
  mark("X01");
  assert.deepEqual((await call("parse_x509_object", { ...empty, kind: "crl" })).revokedCertificates, []);
  const [entry] = parsed.revokedCertificates;
  assert.equal(entry.extensions[0].oid, "2.5.29.21");
  assert.ok(entry.bytes.length && entry.extensions[0].bytes.data);
  mark("X02");
  const found = await call("find_certificate_revocation", { certificate: cert, crl, includeDer: true });
  assert.ok(found.listed && found.issuerMatches && found.entry.revocationDate);
  assert.equal((await call("find_certificate_revocation", { certificate: cert, crl: empty })).listed, false);
  assert.equal((await call("find_certificate_revocation", { certificate: otherCert, crl })).issuerMatches, false);
  mark("X03");
  for (const document of [cert, crl]) {
    const verified = await call("verify_x509_signature", { document, issuerCertificate: cert });
    assert.equal(verified.result.status, "ok", verified.result.summary);
  }
  const bad = hex(crl.data.slice(0, -2) + (parseInt(crl.data.slice(-2), 16) ^ 1).toString(16).padStart(2, "0"));
  assert.equal((await call("verify_x509_signature", { document: bad, issuerCertificate: cert })).result.status, "error");
  const unsupported = Certificate.fromBER(Buffer.from(cert.data, "base64"));
  unsupported.signatureAlgorithm.algorithmId = "1.2.3.4.5.6";
  assert.equal((await call("verify_x509_signature", { document: hex(der(unsupported)), issuerCertificate: cert })).result.status, "unsupported");
  mark("X04");
  const documents = [cert, crl, empty];
  const past = await call("validate_x509_documents", { documents, checkDate: "2000-01-01T09:00:00+09:00" });
  assert.ok(past.results.some(r => r.check === "Certificate validity" && r.status === "warning"));
  const future = await call("validate_x509_documents", { documents, checkDate: "2050-01-01T00:00:00Z" });
  assert.ok(future.results.some(r => r.check === "Certificate validity" && r.status === "error"));
  assert.ok(future.results.some(r => r.check === "CRL freshness" && r.status === "warning"));
  assert.ok(future.results.some(r => r.check === "CRL freshness" && r.status === "error"));
  mark("X05");
  const report = await call("validate_x509_documents", { documents });
  assert.ok(report.results.some(r => r.check === "CRL signature" && r.relatedDocumentId === report.documents[0].id && r.status === "ok"));
  assert.ok(report.results.some(r => r.check === "CRL lookup" && r.status === "error"));
  mark("X06");
  const x = await call("parse_x509_object", { ...cert, ...options, derEncoding: "base64" });
  assert.equal(JSON.parse(parsed.abstractText).revokecertificates[0].serialnumber, x.serialNumber);
  assert.equal(JSON.parse(x.abstractText).serialnumber, "serialnumber");
  assert.deepEqual(await call("parse_x509_object", { ...cert, abstractOnly: true }), { kind: "certificate", abstractText: x.abstractText });
  mark("X07");
  assert.ok(x.issuer.rdns && x.subject.encodings);
  assert.equal(x.validdays, 365);
  mark("X08");
  const fields = flatten(x.tree);
  for (const label of ["Not Before", "Not After", "Version"]) assert.ok(fields.find(n => n.label === label)?.bytes.data);
  assert.equal(fields.find(n => n.label === "Version").bytes.data, Buffer.from(ca.tbsView).toString("base64"));
  mark("X09");
  assert.match(x.pem, /BEGIN CERTIFICATE/);
  assert.match(parsed.pem, /BEGIN X509 CRL/);
  assert.equal((await call("parse_x509_object", { data: parsed.pem, includeDer: true })).bytes.data, crl.data);
  mark("X10");
}

export async function checkFamily(context) {
  const seen = new Set();
  const test = {
    ...context,
    mark: id => {
      assert.ok(!seen.has(id), "Duplicate coverage " + id);
      seen.add(id);
    },
    rejects: async (name, args) => {
      const result = await context.client.callTool({ name, arguments: args });
      assert.equal(result.isError, true, "Expected failure from " + name);
    },
  };
  await editor(test);
  await builder(test);
  await resolver(test);
  const issued = await keyMaterial(test);
  await x509({ ...test, ...issued });
  await checkRadar({ ...test, ...issued });
  const range = (prefix, n) => Array.from({ length: n }, (_, i) => prefix + String(i + 1).padStart(2, "0"));
  const ids = [
    ...range("E", 8), ...range("X", 10), "K01", "K02", "K03", "K05", "K06", "K07", "K08", "K13",
    ...range("B", 7), ...range("S", 8), ...range("R", 28), "R34",
  ];
  assert.equal(ids.length, 70);
  assert.deepEqual(seen, new Set(ids));
  return seen;
}

async function builder({ call, rejects, mark }) {
  for (const bundle of ["{", { id: "bad", entries: [{}] }]) {
    const invalid = await call("inspect_asn1_bundle", { bundle });
    assert.ok(invalid.hasErrors && invalid.diagnostics.some(d => d.severity === "error" && d.code && Array.isArray(d.path)));
  }
  mark("B01");
  const bundle = {
    id: "test", version: "1", label: "local", extra: { privateField: 123 },
    schema: { format: "asn1", source: "Bundle DEFINITIONS ::= BEGIN First ::= INTEGER Second ::= BOOLEAN END" },
    entries: [
      { typeName: "First", sampleInput: 7 },
      { id: "First", typeName: "Second", defaultInput: false, vendor: 42, uiProfile: { title: "Bool" } },
    ],
  };
  const inspected = await call("inspect_asn1_bundle", { bundle: JSON.stringify(bundle), entry: "First" });
  assert.equal(inspected.selected.typeName, "Second");
  assert.equal(inspected.input, false);
  assert.equal(inspected.sampleInputs.First, 7);
  assert.equal(inspected.defaultInputs.Second, false);
  assert.equal(inspected.uiProfiles.Second.title, "Bool");
  assert.equal(inspected.schemaFormat, "asn1");
  mark("B02");
  const built = await call("build_asn1_bundle", { bundle, entry: "First", input: true, schema: parseAsn1Definition(bundle.schema.source) });
  assert.equal(built.data, "0101ff");
  assert.deepEqual(JSON.parse(built.bundleJson), built.bundle);
  assert.deepEqual(built.bundle.extra, bundle.extra);
  assert.deepEqual(built.bundle.entries[0], bundle.entries[0]);
  assert.deepEqual(built.bundle.entries[1], { ...bundle.entries[1], sampleInput: true });
  assert.equal((await call("inspect_asn1_bundle", { bundle: built.bundle })).schemaFormat, "schema-model");
  assert.equal((await call("build_asn1_bundle", { bundle: built.bundle, entry: "Second" })).data, built.data);
  mark("B03");

  const catalog = await call("get_asn1_builder_catalog", { includeExamples: true, includePkiDefinition: true, alias: "commonName" });
  assert.equal(catalog.namedObjects.length, 12);
  let samples = 0;
  for (const { id: namedObject } of catalog.namedObjects) {
    const { bundle } = await call("inspect_asn1_bundle", { namedObject });
    for (const entry of bundle.entries) {
      if (!("sampleInput" in entry)) continue;
      const actual = await call("build_asn1_bundle", { namedObject, entry: entry.id ?? entry.typeName });
      assert.ok(actual.built, namedObject + "/" + entry.typeName);
      const source = actual.bundle.schema;
      const schema = source.format === "asn1" ? parseAsn1Definition(source.source) : source.schema;
      const expected = createInstance(schema, entry.typeName, entry.sampleInput);
      assert.equal(actual.data, Buffer.from(expected.der).toString("hex"));
      samples++;
    }
  }
  assert.equal(samples, 71);
  mark("B04");
  assert.ok(catalog.pkiComponentDefinition.includes("Certificate"));
  assert.ok(catalog.exampleDefinition && catalog.exampleSchema.types && catalog.exampleInput);
  mark("B05");
  const resolved = await call("encode_asn1_value", { definition: bundle.schema.source, typeName: "First" });
  assert.equal(resolved.type.kind, "integer");
  assert.equal((await call("encode_asn1_value", { type: resolved.type, input: 42 })).data, "02012a");
  assert.equal((await call("encode_asn1_value", { type: { kind: "null" }, input: null })).data, "0500");
  const withOid = { definition: "OIDTest DEFINITIONS ::= BEGIN T ::= SEQUENCE { oid [0] IMPLICIT OBJECT IDENTIFIER, extra SET OF OBJECT IDENTIFIER } END", typeName: "T", input: { oid: "2.999.3", extra: ["2.999.3", "1.2"] } };
  assert.equal((await call("create_asn1_instance", withOid)).data, "300f8003883703310806012a0603883703");
  await rejects("encode_asn1_value", { type: { kind: "noSuchType" }, input: "bogus" });
  await rejects("encode_asn1_value", { type: { kind: "sequence" } });
  mark("B06");
  assert.equal(Object.keys(catalog.builtInOidNames).length, 16);
  assert.equal(catalog.resolution.oid, "2.5.4.3");
  assert.equal((await call("get_asn1_builder_catalog", { alias: "local", oidNames: { local: "2.999.3" } })).resolution.oid, "2.999.3");
  mark("B07");
}

async function resolver({ call, rejects, mark }) {
  const definition = "Local DEFINITIONS ::= BEGIN AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters NULL OPTIONAL } Count ::= INTEGER END";
  const additional = "Second DEFINITIONS ::= BEGIN Label ::= UTF8String END";
  const local = await call("inspect_asn1_definitions", { definitions: [definition, additional] });
  assert.deepEqual(local.modules.map(m => m.name), ["Local", "Second"]);
  assert.equal(local.targets.length, 3);
  mark("S01");
  const combined = await call("inspect_asn1_definitions", { definition, includeBuiltIn: true });
  assert.equal(combined.modules[0].name, "PkiComponents");
  assert.ok(combined.corpora.corpora[0].sourceText.includes("Certificate"));
  const doc = hex("300706038837030500");
  const query = { ...doc, definition, includeBuiltIn: true, includeNodes: true, oidNames: { "2.999.3": "test" } };
  const { roots: [root] } = await call("sift_asn1_definition_candidates", query);
  assert.deepEqual(root.candidates.filter(c => c.typeName === "AlgorithmIdentifier").map(c => c.moduleName).sort(), ["Local", "PkiComponents"]);
  mark("S02");
  const scoped = await call("sift_pki_asn1_definition_candidates", { ...doc, definition, profiles: ["components"] });
  assert.equal(scoped.roots[0].candidates[0].moduleName, "Local");
  mark("S03");
  for (const nodes of [root.node, [root.node]]) {
    const reranked = await call("sift_asn1_definition_candidates", { nodes, definition, includeBuiltIn: true });
    assert.deepEqual(reranked.roots[0].candidates, root.candidates);
    assert.deepEqual(reranked.roots[0].features, root.features);
  }
  await rejects("sift_asn1_definition_candidates", { ...doc, nodes: root.node });
  await rejects("sift_asn1_definition_candidates", { nodes: { ...root.node, encodedBytes: { 0: 1, 2: 3 } } });
  mark("S04");
  const no = await call("match_asn1_type", { definition, nodes: root.node, typeName: "Count", moduleName: "Local", nodePath: "$.0", schemaPath: "local.Count" });
  assert.equal(no.score, 0);
  assert.equal(no.possible, false);
  assert.ok(no.diagnostics.length);
  await rejects("match_asn1_type", { ...query, typeName: "AlgorithmIdentifier" });
  const yes = await call("match_asn1_type", { ...query, typeName: "AlgorithmIdentifier", moduleName: "Local", schemaPath: "Custom" });
  assert.ok(yes.possible && yes.matchedPaths.some(p => p.schemaPath === "Custom.algorithm"));
  mark("S05");
  const annotated = await call("inspect_asn1_node", { nodes: root.node, candidate: root.candidates[0] });
  assert.equal(annotated.annotatedTree[0].children[0].fieldName, "algorithm");
  assert.equal((await call("inspect_asn1_node", { nodes: root.node, nodeId: "2" })).features.tagNumber, 6);
  mark("S06");
  const expanded = await call("sift_asn1_definition_candidates", { ...query, ...hex("30810706038837030500"),
    validateRoundTrip: false, context: { source: "local" }, includeSubtrees: true, maxResults: 120, maxSubtreeDepth: 20, maxSubtreeReports: 250 });
  assert.deepEqual(expanded.roots[0].features.oidValues, ["2.999.3"]);
  assert.deepEqual(expanded.roots[0].features.oidNames, ["test"]);
  assert.ok(expanded.roots[0].subtrees);
  mark("S07");
  const imported = await call("inspect_asn1_definitions", { corpora: combined.corporaJson });
  assert.deepEqual(imported.corpora, combined.corpora);
  assert.deepEqual(imported.modules, combined.modules);
  const dup = { name: "one", sourceText: definition };
  await rejects("inspect_asn1_definitions", { corpora: { version: 1, corpora: [dup, { ...dup, name: " ONE " }] } });
  await rejects("inspect_asn1_definitions", { corpora: { version: 1, corpora: [{ ...dup, sourceText: " " }] } });
  await rejects("inspect_asn1_definitions", { corpora: { version: 2, corpora: [] } });
  mark("S08");
}
