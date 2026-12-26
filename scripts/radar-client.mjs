import assert from "node:assert/strict";

const hex = data => ({ data, format: "hex" });
const text = data => ({ data, format: "utf8" });
const part = data => ({ kind: "bytes", ...hex(data) });
const hits = report => report.events.filter(e => e.kind === "hit").map(e => e.finding);
const custom = body => ({ profile: "none", sources: [{ name: "local.asn1", text: "Local DEFINITIONS ::= BEGIN " + body + " END" }] });
const candidate = (result, name) => result.candidates.find(c => c.name === "PKI." + name);
const has = (candidate, code) => candidate.evidence.some(e => e.code === code);
const sample = "3003020101";
const alg = "300506032b6570";
const signedData = "302306092a864886f70d010702a01630140201013100300b06092a864886f70d0107013100";

async function discovery({ client, call, rejects, mark }) {
  const scan = args => call("scan_asn1", args);
  const input = hex("aabb3006020101020103ff300302017f");
  const raw = await scan(input);
  assert.deepEqual(hits(raw).map(f => [f.start, f.end]), [["2","10"], ["11","16"]]);
  assert.equal(raw.summary.bytesRead, "16");
  const paged = await scan({ ...input, maxEvents: 1 });
  assert.equal(paged.page.nextEventOffset, 1);
  assert.deepEqual((await scan({ ...input, eventOffset: paged.page.nextEventOffset })).events, raw.events.slice(1));
  mark("R01");

  const log = text('log="0x3003020101"; body="MAMCAQE"; bytes=<30 03 02 01 01>');
  const found = await scan({ ...log, includeBytes: true, encoding: "hex" });
  assert.deepEqual(hits(found).map(f => f.decoded.encoding), ["hex", "base64", "hex"]);
  assert.ok(found.files.every(f => f.data === sample));
  const pem = text("-----BEGIN EXAMPLE-----\nMAMCAQE=\n-----END EXAMPLE-----\n");
  assert.ok(hits(await scan(pem)).some(f => f.decoded?.encoding === "base64"));
  mark("R02");

  const nested = n => text('payload="' + Buffer.from("ff".repeat(n) + sample + "aa", "hex").toString("base64") + '"');
  assert.equal(hits(await scan({ ...log, level: "fast" })).length, 0);
  assert.equal(hits(await scan({ ...nested(3), level: "standard" })).length, 0);
  assert.ok(hits(await scan({ ...nested(3), level: "deep" })).length);
  mark("R03");

  for (const sub of ["adbe.pkcs7.detached", "ETSI.CAdES.detached"]) {
    const pdf = text("%PDF-1.7\n<< /Type /Sig /SubFilter /" + sub + " /Contents <" + signedData + "00".repeat(128) + "> >>\n%%EOF");
    const report = await scan({ ...pdf, includeBytes: true, encoding: "hex" });
    const hit = hits(report).find(f => candidate(f, "ContentInfo")?.evidence.some(e => e.code === "CONTENT_TYPE" && e.detail.includes("signedData")));
    assert.equal(report.files.find(copy => copy.id === hit.id).data, signedData);
    assert.equal(Number(hit.end) - Number(hit.start), signedData.length);
  }
  mark("R04");

  for (const [roots, tags] of [["sequence", [16]], ["containers", [17,16]], ["schema", [2]], ["all", [17,16,2]]]) {
    const out = await scan({ ...hex("31003000020101"), ...custom("Count ::= INTEGER"), roots });
    assert.deepEqual(hits(out).map(f => f.root.tagNumber), tags);
  }
  const filtered = await scan({ ...hex("3009" + alg + "0500"), minConfidence: "high" });
  assert.equal(hits(filtered).length, 1);
  assert.ok(!filtered.events.some(e => e.kind === "relation"));
  mark("R05");

  for (let i = 1; i <= 3; i++) {
    const source = nested(i);
    const [finding] = hits(await scan({ ...source, level: "deep" }));
    assert.equal(finding.decoded.start, String(i));
    assert.equal(finding.decoded.end, String(i + 5));
    assert.ok(BigInt(finding.start) >= BigInt(finding.decoded.fieldStart) && BigInt(finding.end) <= BigInt(finding.decoded.fieldEnd));
    assert.equal((await call("extract_asn1_finding", { ...source, finding, encoding: "hex" })).data, sample);
  }
  mark("R06");

  const original = hex("ff308103020101ff");
  const exact = await scan({ ...original, mode: "ber", includeBytes: true, encoding: "hex" });
  assert.equal(exact.files[0].data, "308103020101");
  const [finding] = hits(exact);
  assert.equal((await call("extract_asn1_finding", { ...original, finding, encoding: "hex" })).data, exact.files[0].data);
  await rejects("extract_asn1_finding", { ...hex("ff00"), finding });
  mark("R07");

  const chunks = [part("3006020101"), { kind: "gap", missingBytes: "3" }, part("3003"), part("020101"),
    { kind: "gap" }, part(sample), { kind: "gap", missingBytes: "18446744073709551616" }, part(sample)];
  const split = await scan({ chunks, partials: true, includeBytes: true });
  assert.deepEqual(hits(split).map(f => [f.segment, f.start]), [[0,"0"], [0,"8"], [1,"0"], [1,"18446744073709551621"]]);
  for (const finding of hits(split).slice(1)) {
    assert.equal((await call("extract_asn1_finding", { chunks, finding, encoding: "hex" })).data, sample);
  }
  assert.deepEqual(hits(await scan({ chunks: [part("3003"), { kind: "gap" }, part("020101")] })), []);
  mark("R08");
  const partial = hits(split)[0];
  assert.deepEqual([partial.status, partial.reasons[0], partial.expectedEnd, partial.der], ["partial", "GAP_KNOWN", "8", "unknown"]);
  assert.equal(split.fragments.length, 1);
  assert.equal(split.files.length, 3);
  await rejects("extract_asn1_finding", { chunks, finding: partial });
  const truncated = await scan({ chunks: [part("3006020101"), { kind: "gap" }, part("3006020101")], partials: true });
  assert.deepEqual(hits(truncated).map(f => f.reasons[0]), ["GAP_UNKNOWN", "TRUNCATED_EOF"]);
  mark("R09");

  const notifications = [];
  const progress = await client.callTool({
    name: "scan_asn1", arguments: { chunks: [part("3008" + sample), part("020102")], progress: true },
  }, undefined, { onprogress: p => notifications.push(JSON.parse(p.message)) });
  assert.ok(!progress.isError);
  const result = JSON.parse(progress.content[0].text);
  assert.deepEqual(notifications, [...result.events, result.summary]);
  assert.deepEqual(notifications.map(e => e.kind), ["hit", "hit", "relation", "summary"]);
  const [child, parent, link] = notifications;
  assert.equal(link.childId, child.finding.id);
  assert.equal(link.parentId, parent.finding.id);
  assert.equal(link.path, "$[0]");
  mark("R10");

  const limited = await scan({ ...hex("30023000"), limits: { maxDepth: 1 } });
  assert.equal(limited.summary.coverage, "limited");
  assert.ok(limited.events.some(e => e.kind === "diagnostic" && e.code === "LIMIT_DEPTH" && e.at.start));
  assert.ok(limited.summary.metrics.peakBufferBytes > 0 && BigInt(limited.summary.metrics.work) > 0n);
  const excluded = await scan({ ...hex("3006020101040141"), limits: { maxElementBytes: 3 } });
  assert.equal(excluded.summary.coverage, "normal");
  assert.ok(BigInt(excluded.summary.filteredHeaders) > 0n);
  mark("R22");
  const lines = await scan({ ...input, reportFormat: "ndjson", includeBytes: true });
  assert.deepEqual(lines.ndjson.trim().split("\n").map(line => JSON.parse(line)), [...raw.events, raw.summary]);
  assert.ok(!lines.ndjson.includes('"bytes":'));
  assert.equal(lines.files[0].filename, "0-2-10.der");
  mark("R26");
}

export async function checkRadar(context) {
  await discovery(context);
  await encoding(context);
  await schemas(context);
  await inference(context);
}

async function encoding({ call, mark }) {
  const inspect = data => call("inspect_asn1_encoding", hex(data));
  for (const [encoded, code] of [
    ["02810101", "NON_MINIMAL_LENGTH"], ["010101", "DER_BOOLEAN_TRUE"], ["06028000", "NON_MINIMAL_OID"],
    ["02020001", "REDUNDANT_SIGN"], ["03020800", "BIT_UNUSED_COUNT"], ["1f1e00", "INVALID_HIGH_TAG"],
    ["0c01ff", "INVALID_UTF8"], ["300302010100", "TRAILING_BYTES"],
  ]) {
    assert.equal((await inspect(encoded)).derCheck.code, code);
  }
  assert.equal((await inspect("30030201")).der, "unknown");
  mark("R11");
  const octets = await inspect("24800401410401420000");
  assert.equal(octets.logicalValue.data, "4142");
  assert.equal(octets.der, "nonDer");
  assert.equal(octets.berCheck.status, "complete");
  const bits = await inspect("2380030200aa030205a00000");
  assert.equal(bits.unusedBits, 5);
  assert.equal(bits.logicalValue.data, "05aaa0");
  assert.equal(bits.bitPayload.data, "aaa0");
  mark("R12");
}

async function schemas({ call, mark, cert, csr, keys }) {
  const compile = args => call("compile_asn1_schema", args);
  const request = {
    sources: [
      { name: "a.asn1", text: "A DEFINITIONS ::= BEGIN Count ::= INTEGER (0..255) END" },
      { name: "b.asn1", text: "B DEFINITIONS ::= BEGIN IMPORTS Count FROM A; Record ::= SEQUENCE { n Count, data OCTET STRING (SIZE (1..16)), b BOOLEAN OPTIONAL } END" },
    ], firstOctet: 48, identifier: { tagClass: "universal", tagNumber: 16, constructed: true },
    element: hex("30060201070401aa"),
  };
  const valid = await compile(request);
  assert.deepEqual(valid.modules, ["PKI","A","B"]);
  assert.ok(valid.compiled && valid.acceptsStart && valid.acceptsIdentifier);
  assert.deepEqual((await compile({ ...request, useIndex: false })).candidates, valid.candidates);
  const invalid = await compile(custom("Wrong ::= Missing"));
  assert.equal(invalid.compiled, false);
  assert.ok(invalid.diagnostics.some(d => d.code === "INVALID_SCHEMA" && d.source === "local.asn1" && d.line === 1 && d.column > 0));
  mark("R13");
  assert.ok(valid.candidates.some(c => c.name === "B.Record" && c.match === "validated"));
  for (const invalid of ["30050201070400", "3007020201000401aa"]) {
    assert.deepEqual((await compile({ ...request, element: hex(invalid) })).candidates, []);
  }
  mark("R14");
  const rules = custom("Items ::= SET OF INTEGER Flag ::= SEQUENCE { b BOOLEAN DEFAULT FALSE } Check ::= [1] IMPLICIT BOOLEAN");
  for (const [data, code] of [["3106020102020101","DER_SET_ORDER"], ["3003010100","DER_DEFAULT_PRESENT"], ["810101","DER_IMPLICIT_ENCODING"]]) {
    const check = await call("inspect_asn1_encoding", { ...hex(data), ...rules });
    assert.equal(check.der, "nonDer");
    assert.ok(check.reasons.includes(code));
    assert.deepEqual((await compile({ ...rules, element: hex(data) })).candidates, []);
  }
  mark("R15");
  const tie = await compile({ ...custom("Pair ::= SEQUENCE OF INTEGER Alternative ::= SEQUENCE OF INTEGER"), element: hex("3006020101020103") });
  assert.equal(tie.candidates.length, 2);
  assert.ok(tie.candidates.every(c => c.score === 0.7 && c.ambiguities.includes("INDISTINGUISHABLE_SHAPE") && c.evidence.every(e => e.path && e.result)));
  const unresolved = (await compile({ ...custom("Open ::= SEQUENCE { x ANY }"), element: hex(sample) })).candidates[0];
  assert.equal(unresolved.match, "compatible");
  mark("R16");

  const inspect = data => call("inspect_asn1_encoding", { ...data, includeValue: false, includeTree: false });
  const catalog = await call("list_asn1_radar_features");
  assert.ok(catalog.oidRevision && catalog.oids["1.3.101.112"].ref === "RFC 8410");
  assert.equal(Object.keys(catalog.limits).length, 8);
  const correct = await inspect(hex(alg));
  assert.equal(correct.der, "validated");
  assert.ok(has(candidate(correct, "AlgorithmIdentifier"), "PARAMETERS_OK"));
  const wrong = candidate(await inspect(hex("300706032b65700500")), "AlgorithmIdentifier");
  assert.equal(wrong.confidence, "low");
  assert.ok(has(wrong, "PARAMETERS_INVALID"));
  mark("R17");
  const spki = candidate(await inspect({ data: keys.publicKey, format: "base64" }), "SubjectPublicKeyInfo");
  assert.ok(has(spki, "KEY_FORMAT_OK"));
  assert.ok(has(candidate(await inspect(hex("300b300506032b657003020001")), "SubjectPublicKeyInfo"), "KEY_FORMAT_INVALID"));
  mark("R18");
  const x509 = candidate(await inspect(cert), "Certificate");
  for (const code of ["VERSION_OK","SERIAL_OK","VALIDITY_OK","ALGORITHM_EQUAL_OK","SIGNATURE_FORMAT_OK"]) assert.ok(has(x509, code), code);
  mark("R19");
  const pkcs10 = candidate(await inspect(csr), "CertificationRequest");
  assert.ok(has(pkcs10, "CSR_VERSION_OK") && has(pkcs10, "ATTRIBUTES_OK") && has(pkcs10, "SIGNATURE_FORMAT_OK"));
  mark("R20");
  const content = candidate(await inspect(hex("301006092a864886f70d010701a003040141")), "ContentInfo");
  assert.ok(has(content, "CONTENT_TAG_OK"));
  assert.ok(candidate(await inspect(hex(signedData)), "ContentInfo").evidence.some(e => e.code === "CONTENT_TYPE" && e.detail.includes("signedData")));
  mark("R21");

  const comparison = await call("compare_asn1_resolver", {
    ...hex(alg), resolverDefinitions: ["Custom DEFINITIONS ::= BEGIN Id ::= SEQUENCE { v OBJECT IDENTIFIER } END"], includeNode: true,
  });
  assert.equal(comparison.node.children[0].oid, "1.3.101.112");
  assert.ok(comparison.resolver.some(c => c.moduleName === "Custom"));
  assert.ok(comparison.resolver.some(c => c.moduleName === "PkiComponents"));
  assert.deepEqual(comparison.radar, correct.candidates);
  mark("R27");
}

async function inference({ call, mark }) {
  const examples = Array.from({ length: 12 }, (_, i) => Buffer.from([
    48, 6 + (i % 2) * 3, 2, 1, i + 10, 4, 1, 80 + i, ...(i % 2 ? [1, 1, 255] : []),
  ]).toString("hex"));
  const input = hex(examples.join(""));
  const infer = args => call("infer_asn1_definition", args);
  const insufficient = await infer({ inputs: [...examples.slice(0, 9), ...examples.slice(0, 6)].map(hex) });
  assert.equal(insufficient.proposals.length, 0);
  assert.equal(insufficient.duplicates, 6);
  const proposed = await infer({ inputs: examples.map(hex), negatives: [hex("3006020103020104"), hex(examples[2])] });
  assert.equal(proposed.proposals[0].distinct, 12);
  assert.equal(proposed.proposals[0].kind, "optional");
  assert.match(proposed.asn1, /BOOLEAN OPTIONAL/);
  assert.ok(!proposed.rescan);
  mark("R23");
  const p = proposed.proposals[0];
  assert.ok(p.training && p.holdout && p.holdout === p.tested && p.tested === p.matched);
  assert.equal(p.negativeTests, 2);
  assert.equal(p.falseMatches, 1);
  assert.ok(p.counterexamples.length && p.alternatives.length);
  const live = await infer({ inputs: [{ ...input, live: true }] });
  assert.ok(live.proposals[0].limitations.includes("NOT_FULLY_RETESTED"));
  for (const recheck of [hex("00".repeat(input.data.length / 2)), hex("ff")]) {
    const changed = await infer({ inputs: [{ ...input, recheck }] });
    assert.ok(changed.proposals[0].limitations.includes("SOURCE_CHANGED"));
  }
  mark("R24");
  const selected = await infer({ inputs: [input], rescan: input });
  assert.equal(selected.proposed.text, selected.asn1);
  assert.deepEqual(JSON.parse(selected.reportJson).proposals, selected.proposals);
  assert.equal(hits(selected.rescan).filter(f => f.candidates.some(c => c.name === selected.proposals[0].id)).length, 12);
  assert.ok(hits(await call("scan_asn1", input)).every(f => !f.candidates.some(c => c.name.startsWith("RadarInferred."))));
  mark("R25");
}
