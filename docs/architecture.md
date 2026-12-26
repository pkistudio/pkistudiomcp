# Architecture Design

## 1. Purpose and System Boundary

PKI Studio MCP is a local-first server that lets AI assistants use PKI Studio family capabilities over MCP. It provides ASN.1 structure parsing, X.509 certificate parsing, key recognition, generation and matching, CSR and self-signed certificate generation, PKCS#12 input/output, DER generation from ASN.1 definitions, and ASN.1 type candidate identification.

The system is responsible for:

- Registering MCP tools and workflow prompts
- Validating MCP input types and ranges with Zod
- Converting between textual PKI representations and byte arrays
- Calling PKI Studio family libraries
- Shaping results as JSON that AI assistants can consume
- Providing stdio and Streamable HTTP transports
- Explicit, restricted retrieval of certificate-related network resources

Certificate authority operations, certificate lifecycle management, persistent secret storage, an audit-log platform, TLS termination, and rate limiting are outside the system boundary.

## 2. System Context

```mermaid
flowchart LR
    Client["MCP client / AI assistant"]
    Stdio["stdio entry point"]
    Http["Streamable HTTP entry point"]
    MCP["MCP server factory\nTools, prompts, and Zod schemas"]
    Adapters["Domain adapters"]
    Family["PKI Studio family\nnpm packages"]
    Fetch["SSRF-aware HTTP client"]
    Network["Public CDP / AIA / OCSP endpoints"]

    Client -->|stdin / stdout| Stdio
    Client -->|HTTP| Http
    Stdio --> MCP
    Http --> MCP
    MCP --> Adapters
    Adapters --> Family
    Adapters -->|only when explicitly requested| Fetch
    Fetch --> Network
```

## 3. Logical Components

| Module | Responsibility | Primary dependencies |
| --- | --- | --- |
| `src/index.ts` | MCP server creation, registration of 53 tools and three prompts, Zod input schemas, and stdio startup | MCP SDK, Zod, all adapters |
| `src/http.ts` | HTTP configuration, routing, optional Bearer authentication, CORS, health endpoints, and Streamable HTTP connection | MCP SDK, `src/index.ts` |
| `src/pkistudio.ts` | ASN.1 parsing, summaries and node operations, OID conversion and resolution, and shared byte conversion | `@pkistudio/dereditor` |
| `src/certificates.ts` | Certificate response serialization and explicit, filtered retrieval | `src/certificate-tree.ts`, `src/safe-fetch.ts` |
| `src/certificate-tree.ts` | Adapt semantic fields and their original DER to the MCP certificate tree | `@pkistudio/x509gadgets`, `asn1js` |
| `src/certificate-resources.ts` | Read URI and AIA access method values from extension DER and build local plans | `asn1js` |
| `src/key-material.ts` | Key recognition, generation and matching; CSR and self-signed certificate generation; PKCS#12 input/output | `@pkistudio/keygadgets` |
| `src/asn1-builder.ts` | ASN.1 definition parsing, schema/instance validation, and DER generation | `@pkistudio/derbuilder` |
| `src/asn1-defsifter.ts` | ASN.1 type candidate scoring and PKI profile filtering | `@pkistudio/asn1resolver` |
| `src/wire.ts`, `src/oid.ts`, `src/asn1-editor.ts` | Binary formats, lossless OID arcs, tree edits and reconstruction | DerEditor, Radar |
| `src/key-tools.ts`, `src/x509.ts` | DNs, key identification, PEM, CRL and local issuer validation | Key Gadgets, X.509 Gadgets, PKIjs |
| `src/builder-tools.ts` | Bundle loading, typed encoding, examples and resaving | DER Builder |
| `src/radar-input.ts`, `src/radar-scan.ts`, `src/radar-tools.ts` | Discovery, ranges, streaming reports, schema checks, inference and comparison | ASN.1 Radar |
| `src/radar-cli.ts` | Separate local executable for file and stdin workflows | Pinned Radar CLI |
| `src/safe-fetch.ts` | HTTP(S) retrieval, destination and port restrictions, DNS result pinning, and redirect, size, and time limits | Node.js HTTP/DNS APIs |

The TypeScript build resolves extensionless imports in the family libraries' declarations with bundler resolution. The emitted code is plain ESM for Node. Local imports use explicit `.js` paths and the stdio test runs the compiled entry point.

The compiler checks dependency declarations on every build. DerEditor 0.1.x ships JavaScript, so `src/types/dereditor.d.ts` describes the core, OID resolver and viewer entry points used by MCP and X.509 Gadgets. PKIjs 3.4.0 delegates `generateKey` to Web Crypto. The module augmentation in `src/types/pkijs.d.ts` adds the missing X25519 overload for TypeScript 6. Recheck these declarations when upgrading either package and remove them once upstream types cover the same APIs.

Dependencies flow in one direction from the MCP boundary to domain adapters and then to PKI Studio family libraries. Because `src/http.ts` also uses `createPkiStudioMcpServer` from `src/index.ts`, tool definitions do not diverge between transports.

## 4. Runtime Topology

### 4.1 stdio

1. The `pkistudiomcp` command starts `dist/index.js`.
2. The OID name dictionary is loaded before connecting to stdio.
3. `createPkiStudioMcpServer()` registers tools and prompts.
4. The server connects to `StdioServerTransport`.
5. The MCP SDK dispatches requests received over standard input/output to tool handlers.

stdio is intended primarily for local MCP clients. Startup and error messages are written to standard error so they do not interfere with the protocol on standard output.

### 4.2 Streamable HTTP

1. The `pkistudiomcp-http` command starts `dist/http.js`.
2. The process reads the bind address, MCP path, authentication, CORS, and limits from environment variables.
3. `/healthz` and `/readyz` return `{ "ok": true }`.
4. On the configured MCP path, the server checks authentication and the declared Content-Length.
5. A new MCP server and `StreamableHTTPServerTransport` are created for each request, then the server is closed when the response closes.

The HTTP transport uses `sessionIdGenerator: undefined` and retains no server-side MCP session. Each request is therefore processed independently.

## 5. Major Data Flows

### 5.1 ASN.1 Parsing

```mermaid
sequenceDiagram
    participant C as MCP client
    participant M as index.ts
    participant A as pkistudio.ts
    participant P as DerEditor

    C->>M: parse_asn1(data, format, options)
    M->>M: Validate input with Zod
    M->>A: parseAsn1(input)
    A->>P: parseAsn1 + OID name dictionary
    P-->>A: Parsed tree
    A-->>M: JSON-serializable result
    M-->>C: Formatted JSON in text content
```

Node IDs returned by `parse_asn1` are passed together with the same input data to `describe_node`, `extract_asn1_node`, and `asn1_node_value`. The server does not retain parsed results in a session.

### 5.2 Certificate Parsing and Network Retrieval

`parse_certificate` returns the certificate tree, network resources, and retrieval plans without performing network access. External requests occur only when the separate `fetch_certificate_network_resources` tool is called.

```mermaid
flowchart TD
    Input["Certificate input"] --> Decode["Detect format and decode bytes"]
    Decode --> Parse["Create certificate document with X.509 Gadgets"]
    Parse --> Tree["Serialize certificate tree as JSON"]
    Parse --> Plans["Collect CDP/AIA/OCSP retrieval plans"]
    Plans --> ParseOnly["parse_certificate: return plans only"]
    Plans --> Select["fetch tool: select by kind / URL / count"]
    Select --> Guard["Validate protocol, port, IP, size, and time"]
    Guard --> FetchResult["Return response metadata and bytes"]
```

Resources are fetched sequentially in plan order. Retrieved certificates, CRLs, and OCSP responses are not automatically validated or incorporated into a certificate chain.

### 5.3 Key and Certificate Operations

- Key input is treated as a PKCS#8 private key or SPKI public key.
- Key generation uses the WebCrypto capabilities of the running Node.js runtime and returns PKCS#8 and SPKI.
- Private/public key matching signs and verifies sample data.
- Certificate/public-key matching compares SPKI DER bytes; certificate/private-key matching signs and verifies data.
- CSR and self-signed certificate generation use the supplied private key, public key, Subject DN, and hash algorithm.
- PKCS#12 read results include key material and certificate bytes. PKCS#12 writing bundles one or more private keys with optional certificates.

## 6. Data Representation

- MCP input is JSON, and binary values are passed as strings.
- Input formats are generally selected from `auto`, `der`, `ber`, `pem`, `base64`, `headerless-pem`, and `hex`.
- Binary output uses `hex` or `base64`, with defaults defined by each tool.
- Tool results are returned as an indented JSON string in a single MCP `text` content item.
- Certificate document timestamps are returned as ISO 8601 strings.
- DerEditor provides the bundled OID dictionary. Optional `PKISTUDIOMCP_OID_NAMES_PATH` additions load at startup. Invalid operator configuration prevents startup. Per-request overrides stay local to a call.

## 7. State and Concurrency

- MCP requests use no database or persistent cache. The separate Radar CLI writes files only when invoked with output options.
- The dictionary and library caches contain no request data. Reusable documents, nodes, bundles and definitions travel as inputs to the next call.
- stdio uses one MCP server for the lifetime of the process.
- HTTP creates a new MCP server for every request.
- Certificate network resources are fetched sequentially within a single tool call.

## 8. Extension Principles

- Keep tool registration and Zod schemas in `createPkiStudioMcpServer()` so changes reach both transports.
- Put PKI logic in the corresponding adapter module and keep protocol-boundary concerns in `src/index.ts`.
- Separate any operation that performs external communication from local-processing tools, and make network access explicit in its tool name and description.
- Apply depth, count, size, or preview limits to large binary values and trees.
- When updating PKI Studio family dependencies, review supported behavior, tool descriptions, smoke tests, and README/Wiki documentation.
