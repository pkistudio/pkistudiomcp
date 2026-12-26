# Testing Strategy

## 1. Purpose

The current test suite is centered on fast smoke coverage. It verifies that the project builds on supported Node.js versions, core PKI operations work from the distributable JavaScript output, and the npm package contains the expected files.

## 2. Local Validation Commands

| Command | Behavior |
| --- | --- |
| `npm run build` | Removes `dist`, compiles TypeScript into `dist`, and makes the CLI files executable |
| `npm run typecheck` | Checks the source and all imported declaration files without writing build output |
| `npm run check` | Builds and then checks `dist/index.js` syntax with `node --check` |
| `npm run smoke` | Builds and then runs `scripts/smoke-test.mjs` |
| `npm run test` | Builds and runs adapter, stdio, Streamable HTTP and Radar CLI tests |
| `npm pack --dry-run` | Previews the npm package contents |

Run the following for normal changes:

```sh
npm run test
```

For releases, dependency updates, or package layout changes, also run:

```sh
npm pack --dry-run
```

## 3. Current Smoke Coverage

`scripts/smoke-test.mjs` runs against the built `dist` output.

| Area | Behavior currently covered |
| --- | --- |
| DerEditor entry points | Core and viewer identity, DOM-free startup and OID names |
| ASN.1 parsing | Parsing a simple SEQUENCE containing an INTEGER |
| ASN.1 Builder | Definition parsing, duplicate-field diagnostics, invalid-instance diagnostics, DER generation, and summary |
| ASN.1 Resolver | Finding `AlgorithmIdentifier` through both the PKI corpus and a custom definition |
| Keys | Generating an RSA 2048 key pair and verifying the private/public key relationship |
| CSR | Generating a CSR containing a Subject DN |
| Self-signed certificate | Generating a certificate valid for 30 days |
| Certificate/key matching | Matching the generated certificate to its public key |
| Certificate parsing | Verifying that the generated certificate root is of kind `certificate` |
| Network plans | Verify no-resource, AIA, CDP, duplicate URI, filtering, and skipped OCSP cases |
| SSRF protection | Rejecting an HTTP request to `127.0.0.1` |
| PKCS#12 | Writing a key and certificate to PFX, then reading it back and finding one key |

The suite generates key pairs at runtime. `scripts/fixtures/plan-only.pem` is a synthetic public certificate with test URIs. Its private key is discarded. No network service is required.

`scripts/stdio-test.mjs` launches the compiled server through an npm-style symlink on Unix, invokes all 53 tools, and retrieves all three prompts through `scripts/check-client.mjs`. An optional first argument selects an installed Node.js entry point.

The same client assertions run over Streamable HTTP on loopback using an ephemeral bearer token. The HTTP test also checks 401, 404, 413, CORS preflight, health routes and request-local overrides. The CLI suite checks file and stdin scanning, BER extraction, overwrite protection, inference and exit codes. The [coverage table](family-coverage.md) maps all 70 audit IDs to their tool calls.

## 4. CI Matrix

GitHub Actions CI runs the same `npm run test` and `npm pack --dry-run` commands on Node.js 24 and 26. This validates the minimum version declared in `package.json` and type/WebCrypto compatibility across current runtimes.

The npm release workflow repeats the full test suite and package preview on Node.js 24 before publication.

## 5. Validation by Change Type

| Change | Required validation |
| --- | --- |
| MCP tool or Zod schema | `npm run test`, representative valid and invalid input, and tool listing/description review |
| ASN.1 parsing or OID | Multiple input formats, node-ID operations, limits, and known/unknown OIDs |
| ASN.1 Builder | Successful generation, schema diagnostics, instance diagnostics, and known unsupported syntax |
| Definition Sifter | Built-in/custom corpora, profiles, no-candidate cases, and child-TLV limits |
| Keys, CSR, or certificates | Supported algorithms, key mismatch, malformed DER, DN handling, validity, and Key Usage boundaries |
| PKCS#12 | Correct/incorrect passwords, multiple keys, with/without certificates, and input/output formats |
| `safe-fetch` | IP classification, DNS, ports, redirects, size limits, timeouts, and GET/POST |
| HTTP boundary | MCP requests, OPTIONS, authentication, CORS, 404, 413, 500, health/readiness, and shutdown |
| Dockerfile | Local build, non-root execution, health check, and both stdio/HTTP startup modes |
| Dependency update | `npm run test`, `npm pack --dry-run`, and review of supported behavior in README, Wiki, and design docs |

## 6. Known Testing Gaps

The current smoke test does not directly cover:

- HTTP timeout behavior and streaming body limits
- Successful external HTTP retrieval, OCSP POST, redirects, oversized responses, or timeouts
- Each rejected IPv4/IPv6 range or multiple DNS answers
- Every input format and output encoding
- Every supported key algorithm and runtime-specific differences
- Error contracts for malformed certificates, PFX, and ASN.1 data
- Sustained HTTP load or process-wide CPU/memory limits
- End-to-end Docker image and Azure deployment behavior

When changing the HTTP or security boundary, prioritize adding automated coverage for the affected gaps.

## 7. Test Design Guidelines

- Validate the public MCP contract through an MCP SDK client in addition to testing adapters directly.
- Avoid dependence on public external sites in network tests. Use a deliberately controlled test server and DNS strategy.
- If private keys or PFX files are committed as fixtures, mark them clearly as test-only. Prefer runtime generation as the current suite does.
- Cover input limits, malformed bytes, mismatches, timeouts, and partial failures as well as successful cases.
- Prefer explicit assertions on compatibility-critical fields and semantics over complete JSON snapshot locking.
- Keep the Node.js 24 and 26 CI matrix. If the minimum supported version changes, update package metadata and documentation together.

## 8. Documentation Validation

When the design changes, verify mechanically or through review that:

- Every link from `docs/README.md` resolves.
- Tool count, tool names, and prompt names match `src/index.ts`.
- HTTP environment variables and defaults match `src/http.ts`.
- Network limits and SSRF protections match `src/certificates.ts` and `src/safe-fetch.ts`.
- Node.js, npm, Docker, and Azure descriptions match `package.json`, `Dockerfile`, and GitHub Actions.
- User-facing changes are reflected in the README and [GitHub Wiki](https://github.com/pkistudio/pkistudiomcp/wiki).
