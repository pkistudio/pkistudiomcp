# PKI Studio MCP

PKI Studio MCP is a local MCP server for AI-assisted PKI, ASN.1, DER, PEM, X.509 certificate, CSR, key, and PKCS#12 workflows. It exposes PKI Studio family libraries as MCP tools for AI assistants through stdio and Streamable HTTP transports.

Documentation: https://github.com/pkistudio/pkistudiomcp/wiki

Maintainer-facing design documentation: [docs/README.md](https://github.com/pkistudio/pkistudiomcp/blob/main/docs/README.md)

The **0.8.0-family.0** prerelease requires Node.js 24 or later for ASN.1 Radar. The examples below pin this version. Use the npm `next` tag to follow prereleases. The npm and Docker `latest` tags track stable releases.

The server exposes 53 tools and three prompts. See [Family examples (日本語)](docs/family-tools.md) and the [70-item coverage table](docs/family-coverage.md).

Two behavior changes affect existing clients. Self-signed certificates now default to `keyCertSign` and `cRLSign`. Pass `["digitalSignature","keyCertSign","cRLSign"]` to retain the previous selection. OIDs now handle multi-octet initial subidentifiers, so `2.999.3` encodes as `88 37 03`.

The server is designed for local assistant workflows first. Certificate parsing, ASN.1 parsing, key recognition, and PKCS#12 processing run inside the MCP server process. Network fetching is limited to the explicit `fetch_certificate_network_resources` tool.

## Features

- stdio MCP server for local VS Code, GitHub Copilot, Claude Desktop, and other MCP clients.
- Streamable HTTP MCP server for local, containerized, or controlled remote deployments.
- ASN.1 / DER / BER / PEM parsing, summaries, node extraction, and decoded node values.
- Edit ASN.1 trees, control round-trip validation, inspect byte ranges and use request-specific OID names.
- Discover DER and BER in mixed binaries, text or PDF signature containers. Inspect PKI structure and check proposed schemas with ASN.1 Radar.
- Inspect CRLs, look up serials and check local certificate and CRL signatures with supplied issuers.
- X.509 certificate parsing through X.509 Gadgets, including CDP/AIA/OCSP resource plans without automatic network access.
- PKCS#8 private key and SPKI public key recognition, key pair generation, key verification, certificate/key matching, CSR creation, and self-signed certificate creation through Key Gadgets.
- PKCS#12 / PFX import and export helpers for certificate and key bundles.
- DER Builder tools for parsing supported ASN.1 definitions, validating schema/instance JSON, and building DER.
- ASN.1 Resolver tools for ranking likely ASN.1 type definitions for DER/TLV data.
- MCP workflow prompts for certificate inspection, certificate/key comparison, and PKCS#12 analysis.
- Docker image for the Streamable HTTP server.

See the Wiki for details:

- [Getting Started](https://github.com/pkistudio/pkistudiomcp/wiki/Getting-Started)
- [MCP Client Configuration](https://github.com/pkistudio/pkistudiomcp/wiki/MCP-Client-Configuration)
- [Tool Guide](https://github.com/pkistudio/pkistudiomcp/wiki/Tool-Guide)
- [Security Notes](https://github.com/pkistudio/pkistudiomcp/wiki/Security-Notes)
- [HTTP Deployment](https://github.com/pkistudio/pkistudiomcp/wiki/HTTP-Deployment)
- [Testing](https://github.com/pkistudio/pkistudiomcp/wiki/Testing)
- [Development](https://github.com/pkistudio/pkistudiomcp/wiki/Development)

## What Can I Ask?

- Parse this PEM certificate and summarize the issuer, subject, validity, extensions, and ASN.1 structure.
- Show all OIDs found in this DER data and resolve their names.
- Check whether this certificate matches this private key.
- Read this PKCS#12/PFX file and list contained certificates and keys.
- Generate a test key pair, CSR, or self-signed certificate.
- Identify likely ASN.1 type definitions for this DER data.
- Build DER from this ASN.1 definition and JSON instance.

For a longer prompt list, see [Getting Started](https://github.com/pkistudio/pkistudiomcp/wiki/Getting-Started).

## Tool Areas

- Certificate inspection: `parse_certificate`, `parse_asn1`, `summarize_asn1`, `resolve_oid`.
- DER / ASN.1 inspection: `parse_asn1`, `summarize_asn1`, `describe_node`, `extract_asn1_node`, `asn1_node_value`.
- OID utilities: `encode_oid`, `decode_oid_value`, `resolve_oid`.
- Key material: `recognize_key_material`, `generate_key_pair`, `verify_key_pair`, `certificate_matches_key`.
- CSR and test certificates: `create_csr`, `create_self_signed_certificate`.
- PKCS#12 / PFX: `read_pkcs12`, `write_pkcs12`.
- ASN.1 Resolver: `sift_asn1_definition_candidates`, `sift_pki_asn1_definition_candidates`.
- DER Builder: `parse_asn1_definition`, `validate_asn1_schema`, `validate_asn1_instance`, `create_asn1_instance`.
- ASN.1 Radar includes `scan_asn1`, `extract_asn1_finding`, `inspect_asn1_encoding`, `compile_asn1_schema`, `infer_asn1_definition` and `compare_asn1_resolver`.
- X.509 tools include `parse_x509_object`, `find_certificate_revocation`, `verify_x509_signature` and `validate_x509_documents`.

Use `tools/list` to discover the complete schemas. Radar analyzes structure. Check certificate and CRL signatures separately. The local document checks do not establish trust or verify PDF signatures.

## Install

Run the stdio MCP server from npm:

```sh
npx -y @pkistudio/pkistudiomcp@0.8.0-family.0
```

Run the Streamable HTTP MCP server from npm:

```sh
npx -y --package @pkistudio/pkistudiomcp@0.8.0-family.0 pkistudiomcp-http
```

Show the standalone ASN.1 Radar CLI options:

```sh
npx -y --package @pkistudio/pkistudiomcp@0.8.0-family.0 pkistudiomcp-radar --help
```

Package commands:

- `pkistudiomcp`: stdio MCP server.
- `pkistudiomcp-http`: Streamable HTTP MCP server.
- `pkistudiomcp-radar` runs the standalone file and stdin CLI. Run `node dist/radar-cli.js --help` from a build for all flags.

## MCP Client Quick Start

VS Code / GitHub Copilot `.vscode/mcp.json`:

```json
{
  "servers": {
    "pkistudio": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@pkistudio/pkistudiomcp@0.8.0-family.0"]
    }
  }
}
```

Claude Desktop configuration:

```json
{
  "mcpServers": {
    "pkistudio": {
      "command": "npx",
      "args": ["-y", "@pkistudio/pkistudiomcp@0.8.0-family.0"]
    }
  }
}
```

After configuring your client, try one of the prompts in [What Can I Ask?](#what-can-i-ask). For client-specific details, see [MCP Client Configuration](https://github.com/pkistudio/pkistudiomcp/wiki/MCP-Client-Configuration).

## Docker

Start the Family prerelease on the loopback interface:

```sh
docker run --rm -p 127.0.0.1:3000:3000 pkistudio/pkistudiomcp:0.8.0-family.0
```

The Docker image starts the Streamable HTTP server by default. The MCP endpoint is `http://127.0.0.1:3000/mcp`, and health checks are available at `http://127.0.0.1:3000/healthz` and `http://127.0.0.1:3000/readyz`.

For HTTP deployment controls, see [HTTP Deployment](https://github.com/pkistudio/pkistudiomcp/wiki/HTTP-Deployment) and [Security Notes](https://github.com/pkistudio/pkistudiomcp/wiki/Security-Notes).

## Development

To test a local build, run `docker build -t pkistudiomcp:local .` and use `pkistudiomcp:local` in the Docker command above. Builders behind a private CA can pass `--secret id=npm_ca,src=/path/to/ca.pem` to `docker build`. The optional certificate is mounted only during dependency installation.

Use the lockfile for local checks.

```sh
npm ci
npm run check
npm run test
```

Every build checks dependency declarations. Use `npm run typecheck` for a standalone check without writing `dist`.

Run the stdio server locally:

```sh
npm start
```

Run the HTTP server locally:

```sh
npm run start:http
```

For package or release-related changes, also run:

```sh
npm pack --dry-run
```

For standard checks, MCP smoke coverage, package preview, local Wiki clone conventions, and release workflow notes, see [Testing](https://github.com/pkistudio/pkistudiomcp/wiki/Testing) and [Development](https://github.com/pkistudio/pkistudiomcp/wiki/Development).

## PKI Studio Family Dependencies

Starting with 0.7.3, the npm package and Docker image use the current PKI Studio libraries. The existing CLI names, HTTP endpoint, tool names (including `sift_*`), and prompt names are unchanged. ASN.1 Resolver may rank candidates differently. Certificate details can use updated display names.

Certificate parsing stays local. The MCP adapter reads the original extension bytes to build retrieval plans. Only `fetch_certificate_network_resources` sends requests, subject to the existing destination and size limits. OCSP plans without request bytes are skipped.

The server imports these published npm packages.

- `@pkistudio/dereditor`
- `@pkistudio/x509gadgets`
- `@pkistudio/keygadgets`
- `@pkistudio/derbuilder`
- `@pkistudio/asn1resolver`
- `@pkistudio/asn1radar`

Keep these dependencies aligned with the latest compatible PKI Studio family releases when updating MCP tool coverage or documentation.

## License

PKI Studio MCP is licensed under the MIT License. See [LICENSE](LICENSE).
