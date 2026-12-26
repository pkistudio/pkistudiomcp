import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const entry = process.argv[2] ?? fileURLToPath(new URL("../dist/radar-cli.js", import.meta.url));
const temp = mkdtempSync(join(tmpdir(), "pkistudio-radar-"));
const file = name => join(temp, name);
function invoke(args, input, expected = 0) {
  const result = spawnSync(process.execPath, [entry, ...args], { input, encoding: "utf8", timeout: 20000 });
  assert.equal(result.status, expected, result.error?.message ?? result.stderr);
  return result.stdout.trim().split("\n").filter(Boolean).map(line => JSON.parse(line));
}

try {
  const doc = Buffer.from("3003020101", "hex");
  const bytes = Buffer.concat([Buffer.from([255]), doc, Buffer.from("3006020102", "hex")]);
  const args = ["scan", "-", "--level", "fast", "--partials", "--extract-dir", file("found"), "--format", "ndjson"];
  const events = invoke(args, bytes);
  assert.equal(events.at(-1).partials, "1");
  assert.equal(events.at(-1).emitted, "2");
  assert.ok(!events.some(e => e.bytes));
  assert.deepEqual(readdirSync(file("found")), ["0-1-6.der"]);
  assert.deepEqual(readFileSync(file("found/0-1-6.der")), doc);
  // The second scan targets the same name with different bytes.
  invoke(args, Buffer.from("ff3003020109", "hex"), 1);
  assert.deepEqual(readFileSync(file("found/0-1-6.der")), doc);
  invoke(["scan", "-", "--level", "bogus"], doc, 2);
  const limited = invoke(["scan", "-", "--max-depth", "1"], Buffer.from("30023000", "hex"), 3);
  assert.equal(limited.at(-1).coverage, "limited");

  writeFileSync(file("log.txt"), "value=<308103020101>");
  invoke(["scan", file("log.txt"), "--mode", "ber", "--extract-dir", file("ber")]);
  assert.deepEqual(readdirSync(file("ber")), ["0-7-19-hex.ber"]);
  assert.equal(readFileSync(file("ber/0-7-19-hex.ber")).toString("hex"), "308103020101");

  writeFileSync(file("samples.bin"), Buffer.concat(Array.from({ length: 12 }, (_, i) => Buffer.from([48, 6, 2, 1, i, 4, 1, 65 + i]))));
  const infer = ["infer", file("samples.bin"), "--out", file("proposed.asn1"), "--report", file("report.json")];
  assert.ok(invoke(infer)[0].definitionWritten);
  assert.ok(JSON.parse(readFileSync(file("report.json"), "utf8")).proposals.length);
  const rescanned = invoke(["scan", file("samples.bin"), "--schema", file("proposed.asn1"), "--roots", "schema"]);
  assert.equal(rescanned.filter(e => e.finding?.candidates.length).length, 12);
  invoke(infer, undefined, 1);
  console.log("radar CLI: stdin, files, inference, no overwrite, exit codes 0/1/2/3 OK");
} finally {
  rmSync(temp, { recursive: true, force: true });
}
