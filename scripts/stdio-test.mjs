import { mkdtemp, rmdir, symlink, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { checkClient } from "./check-client.mjs";

const script = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const temp = process.platform !== "win32" && !process.argv[2] ? await mkdtemp(join(tmpdir(), "pkistudiomcp-")) : undefined;
const entry = temp ? join(temp, "pkistudiomcp") : process.argv[2] || script;
const client = new Client({ name: "pkistudiomcp-smoke", version: "1.0.0" });
try {
  if (temp) await symlink(script, entry);
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [entry] }));
  const { tools, prompts, coverage } = await checkClient(client);
  console.log(`stdio: ${tools} tools, ${prompts} prompts, ${coverage} Family cases OK`);
} finally {
  await client.close();
  if (temp) {
    await unlink(entry);
    await rmdir(temp);
  }
}
