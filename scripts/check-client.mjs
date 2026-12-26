import { checkFamily } from "./family-client.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Exercise the wire format with ephemeral keys. Keep all private data in memory.
export async function checkClient(client) {
  const { tools } = await client.listTools();
  const { name, version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(client.getServerVersion()?.name, name);
  assert.equal(client.getServerVersion()?.version, version);
  const remaining = new Set(tools.map(tool => tool.name));
  const available = new Set(remaining);
  const call = async (name, args = {}) => {
    remaining.delete(name);
    const result = await client.callTool({ name, arguments: args });
    assert.ok(!result.isError, name + " failed");
    return JSON.parse(result.content[0].text);
  };

  const sample = { data: "300302012a", format: "hex" };
  const parsed = await call("parse_asn1", sample);
  assert.equal(parsed.nodes[0].tagName, "SEQUENCE");
  const node = { ...sample, nodeId: parsed.nodes[0].children[0].id };
  assert.equal((await call("summarize_asn1", sample)).totalNodeCount, 2);
  assert.equal((await call("describe_node", node)).tagName, "INTEGER");
  assert.equal((await call("extract_asn1_node", node)).data, "02012a");
  assert.equal((await call("asn1_node_value", node)).valueBytes, "2a");
  assert.equal((await call("normalize_asn1_input", sample)).data, sample.data);

  const oid = "2.5.4.3";
  const encoded = await call("encode_oid", { oid });
  assert.equal((await call("decode_oid_value", { value: encoded.valueHex })).oid, oid);
  assert.ok((await call("resolve_oid", { oid })).found);

  const definition = "Example DEFINITIONS ::= BEGIN Price ::= INTEGER END";
  const instance = { definition, typeName: "Price", input: 42 };
  assert.deepEqual((await call("parse_asn1_definition", { definition })).typeNames, ["Price"]);
  assert.equal((await call("validate_asn1_schema", { definition })).hasErrors, false);
  assert.equal((await call("validate_asn1_instance", instance)).hasErrors, false);
  assert.equal((await call("create_asn1_instance", instance)).data, "02012a");
  assert.ok(Object.keys((await call("list_asn1_builder_features")).supported).length > 0);

  const fragment = { data: "300d06092a864886f70d01010b0500", format: "hex", maxResults: 3 };
  assert.ok((await call("sift_asn1_definition_candidates", fragment)).roots.length);
  assert.ok((await call("sift_pki_asn1_definition_candidates", fragment)).roots.length);
  assert.ok((await call("list_asn1_definition_sifter_features")).pkiProfiles.x509.includes("Certificate"));

  const algorithm = "ecdsa-p-256";
  assert.ok((await call("list_supported_key_algorithms")).algorithms.some(item => item.id === algorithm));
  const encoding = "base64";
  const generated = await call("generate_key_pair", { algorithm, encoding });
  const keys = {
    privateKey: generated.privateKey.data, privateKeyFormat: encoding,
    publicKey: generated.publicKey.data, publicKeyFormat: encoding,
  };
  const recognized = await call("recognize_key_material", { data: keys.publicKey, format: encoding, kind: "public" });
  assert.equal(recognized.kind, "public");
  assert.equal((await call("verify_key_pair", keys)).matches, true);
  const subject = { ...keys, subjectDn: "CN=example.test, O=Example, C=JP", encoding };
  assert.ok((await call("create_csr", subject)).length > 0);
  const certificate = await call("create_self_signed_certificate", subject);
  const cert = { data: certificate.data, format: encoding };
  const bundle = {
    privateKey: keys.privateKey, privateKeyFormat: encoding,
    certificate: cert.data, certificateFormat: encoding,
  };
  assert.equal((await call("certificate_matches_key", bundle)).matches, true);
  assert.equal((await call("parse_certificate", cert)).document.root.kind, "certificate");
  // The generated certificate has no network resources.
  assert.equal((await call("fetch_certificate_network_resources", cert)).selectedCount, 0);

  const password = "test-only";
  const pfx = await call("write_pkcs12", { keys: [bundle], password, encoding });
  const opened = await call("read_pkcs12", { data: pfx.data, format: encoding, password, encoding });
  assert.equal(opened.keyCount, 1);
  assert.ok(opened.keys[0].privateKey.data === keys.privateKey);
  assert.ok(opened.keys[0].certificate.data === cert.data);

  const coverage = await checkFamily({ client, call, keys, cert, certificate, password, pfx });
  assert.deepEqual([...remaining], []);
  assert.equal(available.size, 53);
  await checkDocumentation(available, coverage, call);
  const { prompts } = await client.listPrompts();
  assert.deepEqual(prompts.map(p => p.name).sort(),
    ["analyze_pkcs12", "compare_certificate_and_key", "inspect_certificate"]);
  for (const { name } of prompts) {
    const result = await client.getPrompt({ name, arguments: {} });
    assert.ok(result.messages[0].content.text.length > 0);
  }
  return { tools: tools.length, prompts: prompts.length, coverage: coverage.size };
}

async function checkDocumentation(available, coverage, call) {
  const read = file => readFileSync(new URL("../" + file, import.meta.url), "utf8");
  const { bin } = JSON.parse(read("package.json"));
  const rows = read("docs/family-coverage.md").split("\n").filter(line => /^\| [A-Z]\d{2} \|/.test(line));
  assert.equal(rows.length, coverage.size);
  for (const row of rows) {
    const [, id, , , column] = row.split("|").map(s => s.trim());
    assert.ok(coverage.has(id), id);
    for (const [, name] of column.matchAll(/\x60([^\x60]+)\x60/g)) {
      assert.ok(available.has(name) || Object.hasOwn(bin, name), id + " references " + name);
    }
  }
  const table = read("docs/interface-design.md").split("\n").filter(line => /\| (No|Yes) \|$/.test(line));
  assert.deepEqual(new Set(table.map(row => row.split("|")[2].replace(/[\x60 ]/g, ""))), available);
  for (const [, json] of read("docs/family-tools.md").matchAll(/\x60\x60\x60json\n([\s\S]*?)\n\x60\x60\x60/g)) {
    const { name, arguments: args } = JSON.parse(json);
    const result = await call(name, args);
    assert.ok(result.built !== false && result.compiled !== false && !result.hasErrors, name);
  }
}
