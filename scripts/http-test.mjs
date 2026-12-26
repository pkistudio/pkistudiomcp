import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:net";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { checkClient } from "./check-client.mjs";

const address = "127.0.0.1";
const reservation = createServer();
reservation.listen(0, address);
await once(reservation, "listening");
const { port } = reservation.address();
await new Promise(resolve => reservation.close(resolve));
const base = "http://" + address + ":" + port;
const endpoint = new URL("/test-mcp", base);
const origin = "https://client.example.test";
const token = randomUUID();
const headers = { Authorization: "Bearer " + token };
const config = await mkdtemp(join(tmpdir(), "pki-http-test-"));
const dictionary = join(config, "names.json");
await writeFile(dictionary, JSON.stringify({ "2.999.77": "OperatorAlias" }));
const entry = process.argv[2] ?? fileURLToPath(new URL("../dist/http.js", import.meta.url));
const server = spawn(process.execPath, [entry], {
  stdio: ["ignore", "ignore", "pipe"],
  env: {
    ...process.env, PKISTUDIOMCP_OID_NAMES_PATH: dictionary,
    PKISTUDIOMCP_HTTP_HOST: address, PKISTUDIOMCP_HTTP_PORT: String(port),
    PKISTUDIOMCP_HTTP_PATH: endpoint.pathname, PKISTUDIOMCP_HTTP_BEARER_TOKEN: token,
    PKISTUDIOMCP_HTTP_CORS_ORIGIN: origin, PKISTUDIOMCP_HTTP_MAX_CONTENT_LENGTH: "1048576",
  },
});
const exit = once(server, "exit");
const client = new Client({ name: "local-http-test", version: "1.0.0" });
try {
  const [ready] = await once(server.stderr, "data", { signal: AbortSignal.timeout(15000) });
  assert.match(ready.toString(), /listening on/);
  server.stderr.pipe(process.stderr);
  for (const path of ["/healthz", "/readyz"]) assert.equal((await fetch(base + path)).status, 200);
  assert.equal((await fetch(base + "/elsewhere")).status, 404);
  assert.equal((await fetch(endpoint)).status, 401);
  const preflight = await fetch(endpoint, { method: "OPTIONS", headers: { Origin: origin } });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("access-control-allow-origin"), origin);
  const large = await fetch(endpoint, { method: "POST", headers, body: "x".repeat(1048577) });
  assert.equal(large.status, 413);
  await client.connect(new StreamableHTTPClientTransport(endpoint, { requestInit: { headers } }));
  const { tools, prompts } = await checkClient(client);
  const configured = await client.callTool({ name: "resolve_oid", arguments: { oid: "2.999.77" } });
  assert.equal(JSON.parse(configured.content[0].text).name, "OperatorAlias");
  const names = await Promise.all(["first", "second", undefined].map(async name => {
    const oid = "2.999.3";
    const result = await client.callTool({ name: "resolve_oid", arguments: { oid, oidNames: name && { [oid]: name } } });
    return JSON.parse(result.content[0].text).name;
  }));
  assert.deepEqual(names, ["first", "second", ""]);
  console.log("HTTP: " + tools + " tools, " + prompts + " prompts, authentication, size limit and isolation OK");
} finally {
  await client.close();
  server.kill("SIGTERM");
  await exit;
  await rm(config, { recursive: true, force: true });
}
