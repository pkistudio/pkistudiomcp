import assert from "node:assert/strict";
import { mkdtemp, rmdir, symlink, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const script = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const temp = process.platform !== "win32" && !process.argv[2] ? await mkdtemp(join(tmpdir(), "pkistudiomcp-")) : undefined;
const entry = temp ? join(temp, "pkistudiomcp") : process.argv[2] || script;
const client = new Client({ name: "pkistudiomcp-smoke", version: "1.0.0" });
try {
  if (temp) await symlink(script, entry);
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [entry] }));
  const { tools } = await client.listTools();
  assert.equal(tools.length, 28);
  assert.ok(tools.some(t => t.name === "fetch_certificate_network_resources"));
  assert.equal((await client.listPrompts()).prompts.length, 3);
  const result = await client.callTool({ name: "parse_asn1", arguments: { data: "3003020101", format: "hex" } });
  assert.ok(!result.isError);
  assert.equal(JSON.parse(result.content[0].text).nodes[0].tagName, "SEQUENCE");
  console.log("stdio: 28 tools, 3 prompts, ASN.1 parse OK");
} finally {
  await client.close();
  if (temp) {
    await unlink(entry);
    await rmdir(temp);
  }
}
