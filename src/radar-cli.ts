#!/usr/bin/env node
// Run the exact CLI shipped with our pinned Radar dependency. Filesystem access
// stays in this local executable, never in MCP tool arguments or the HTTP server.
const entry = new URL("./cli.js", import.meta.resolve("@pkistudio/asn1radar"));
await import(entry.href);
export {};
