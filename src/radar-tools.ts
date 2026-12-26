import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  DEFAULT_LIMITS, OIDS, OID_REVISION, RadarError, infer, readElement, readHeader,
  scan, tagName, valueBytes, type Finding, type InferenceSource, type ReadResult,
} from "@pkistudio/asn1radar";
import { setImmediate, setTimeout } from "node:timers/promises";
import { z } from "zod";
import {
  compile, dataBytes, extract, extraction, identifier, level, limits, mode,
  readRange, roots, schemaOptions, source, stream, streamSource,
} from "./radar-input.js";
import { scanInput, scanOptions } from "./radar-scan.js";
import { encoded, jsonToolResult, outputEncoding, stringify } from "./wire.js";

const inspect = z.object({
  ...source.shape, ...schemaOptions.shape, limits: limits.optional(), encoding: outputEncoding.default("hex"),
  includeValue: z.boolean().default(true), includeTree: z.boolean().default(true),
  baseTag: z.number().int().nonnegative().optional().describe("Universal base tag for the logical value of an implicitly tagged string."),
});

function verdict(read: ReadResult, length: number) {
  if (read.status !== "complete") return read;
  if (read.end !== length) return { status: "invalid", code: "TRAILING_BYTES", end: read.end };
  return { status: "complete", reasons: read.reasons };
}

function inspectEncoding(input: z.output<typeof inspect>) {
  const bytes = dataBytes(input);
  const schema = compile(input);
  const der = readElement(bytes, { mode: "der", limits: input.limits });
  const ber = readElement(bytes, { mode: "ber", limits: input.limits });
  const header = readHeader(bytes, 0, { mode: "ber", limits: input.limits });
  const common = {
    length: bytes.length, header, derCheck: verdict(der, bytes.length), berCheck: verdict(ber, bytes.length),
  };
  if (ber.status !== "complete" || ber.end !== bytes.length) {
    return { ...common, der: common.derCheck.status === "invalid" ? "nonDer" : "unknown" };
  }
  const { node } = ber;

  const isContainer = node.tagClass === "universal" && [16, 17].includes(node.tagNumber);
  // The scanner carries schema-dependent DER diagnostics (SET order, DEFAULT
  // presence, IMPLICIT base constraints) in addition to the reader's verdict.
  let finding: Finding | undefined;
  const diagnostics = [];
  // BER matching keeps candidates whose non-canonical encoding would
  // otherwise cause the DER matcher to discard them without a reason.
  for (const event of scan(bytes, { mode: "ber", schema, roots: isContainer ? "containers" : "all", limits: input.limits })) {
    if (event.kind === "hit" && event.finding.start === 0n && event.finding.end === BigInt(bytes.length)) finding = event.finding;
    if (event.kind === "diagnostic") diagnostics.push(event);
  }
  const tag = input.baseTag ?? (node.tagClass === "universal" ? node.tagNumber : -1);
  const value = input.includeValue ? valueBytes(node, bytes, tag) : undefined;
  return {
    ...common, tagName: tagName(node), tree: input.includeTree ? node : undefined,
    der: finding?.der ?? (ber.der === "nonDer" ? "nonDer" : "unknown"),
    reasons: finding?.reasons ?? ber.reasons, candidates: finding?.candidates ?? [], diagnostics,
    logicalValue: value && encoded(value, input.encoding),
    ...(value && tag === 3 ? { unusedBits: value[0], bitPayload: encoded(value.subarray(1), input.encoding) } : {}),
  };
}

const inferenceSource = streamSource.extend({
  live: z.boolean().default(false).describe("Do not reread this input for validation."),
  recheck: streamSource.optional().describe("Optional second snapshot to detect changed inputs during validation."),
});
const inference = z.object({
  inputs: z.array(inferenceSource).min(1), negatives: z.array(source).optional(),
  ...schemaOptions.shape, profile: schemaOptions.shape.profile.unwrap().default("none"),
  mode: mode.default("der"), roots: roots.default("containers"), limits: limits.optional(),
  rescan: streamSource.extend({ level: level.default("standard") }).optional().describe("Explicitly apply proposed types to this input in this request only."),
});

function inferenceInput(input: z.output<typeof inferenceSource>, signal: AbortSignal): InferenceSource | Uint8Array {
  if (input.live && input.recheck) throw new Error("A live source cannot have a second snapshot.");
  if (input.data !== undefined && !input.chunks && !input.live && !input.recheck) return dataBytes({ data: input.data, format: input.format });
  return {
    chunks: stream(input, signal),
    read: input.live ? undefined : async (start, end, segment) => {
      signal.throwIfAborted();
      // A short reread means the source changed, just as with a shortened
      // file. Let Radar report SOURCE_CHANGED instead of aborting inference.
      return readRange(input.recheck ?? input, { start, end, segment }, !!input.recheck);
    },
  };
}

async function inferDefinition(input: z.output<typeof inference>, signal: AbortSignal) {
  const { asn1, ...report } = await infer(input.inputs.map(item => inferenceInput(item, signal)), {
    mode: input.mode, roots: input.roots, schema: compile(input), limits: input.limits,
    negatives: input.negatives?.map(dataBytes),
  });
  signal.throwIfAborted();
  const proposed = asn1 ? { name: "proposed.asn1", text: asn1 } : undefined;
  const rescan = input.rescan && proposed ? await scanInput(scanOptions.parse({
    ...input.rescan, mode: input.mode, roots: input.roots, limits: input.limits,
    profile: input.profile, useIndex: input.useIndex, sources: [...input.sources ?? [], proposed],
  }), signal) : undefined;
  return { ...report, asn1, proposed, reportJson: stringify(report, 2), rescan };
}

export function registerRadarTools(server: McpServer) {
  server.registerTool("list_asn1_radar_features", {
    title: "List Radar settings and PKI rules",
    description: "Return discovery modes, root filters, resource limits, and the versioned PKI OID rules with references.",
    inputSchema: {},
  }, async () => jsonToolResult({
    levels: level.options, modes: mode.options, roots: roots.options, limits: DEFAULT_LIMITS,
    defaults: { level: "standard", mode: "der", roots: "containers", profile: "pki", partials: false },
    pkiTypes: ["AlgorithmIdentifier", "SubjectPublicKeyInfo", "Certificate", "CertificationRequest", "ContentInfo"],
    oidRevision: OID_REVISION, oids: OIDS, offsetUnit: "zero-based byte ranges with exclusive end, decimal strings",
  }));

  server.registerTool("scan_asn1", {
    title: "Discover ASN.1 in arbitrary data",
    description: "Scan binary bytes or UTF-8 logs, PEM and PDF /Contents for DER/BER. Preserves physical and decoded offsets. Supports gaps, partials and child-parent relations. Identifies structures without verifying signatures.",
    inputSchema: scanOptions.shape,
  }, async (input, extra) => {
    const progressToken = extra._meta?.progressToken;
    let progress = 0;
    const notify = input.progress && progressToken !== undefined ? async (event: unknown) => {
      await extra.sendNotification({
        method: "notifications/progress", params: { progressToken, progress: ++progress, message: stringify(event) },
      });
      await setImmediate(undefined, { signal: extra.signal });
    } : undefined;
    const result = await scanInput(input, extra.signal, notify);
    // The JS stdio client queues notifications in microtasks, but removes its
    // progress handler synchronously on a response in the same read buffer.
    // Give progress a chance to flush before writing the final RPC result.
    if (notify) await setTimeout(5, undefined, { signal: extra.signal });
    return jsonToolResult(result);
  });

  server.registerTool("extract_asn1_finding", {
    title: "Extract one complete Radar finding",
    description: "Supply the same source and a complete finding from scan_asn1. Recover original TLV bytes, including unaligned decoded Base64, without re-encoding.",
    inputSchema: extraction.shape,
  }, async input => jsonToolResult(extract(input)));

  server.registerTool("inspect_asn1_encoding", {
    title: "Check one DER or BER element",
    description: "Check DER and BER separately, restore split string contents, and inspect schema and PKI evidence. No signature or trust validation.",
    inputSchema: inspect.shape,
  }, async input => jsonToolResult(inspectEncoding(input)));

  server.registerTool("compile_asn1_schema", {
    title: "Compile and query a Radar schema",
    description: "Compile local modules and IMPORTS with an optional PKI profile. Query initial octets, identifiers or one complete DER value. Syntax diagnostics include source locations.",
    inputSchema: {
      ...schemaOptions.shape, firstOctet: z.number().int().min(0).max(255).optional(),
      identifier: identifier.optional(), element: source.optional(),
    },
  }, async input => {
    try {
      const schema = compile(input);
      if (!schema) throw new Error("Supply a schema or select the pki profile.");
      const bytes = input.element && dataBytes(input.element);
      return jsonToolResult({
        compiled: true, modules: schema.modules, useIndex: input.useIndex,
        acceptsStart: input.firstOctet === undefined ? undefined : schema.acceptsStart(input.firstOctet),
        acceptsIdentifier: input.identifier && schema.acceptsIdentifier?.(input.identifier),
        candidates: bytes && schema.resolve(bytes, { segment: 0, start: 0n, end: BigInt(bytes.length) }),
        diagnostics: [],
      });
    } catch (error) {
      if (!(error instanceof RadarError)) throw error;
      const location = /^INVALID_SCHEMA: (.*?):(\d+):(\d+) /.exec(error.message);
      return jsonToolResult({
        compiled: false,
        diagnostics: [{ code: error.code, message: error.message, ...(location ? {
          source: location[1], line: Number(location[2]), column: Number(location[3]),
        } : {}) }],
      });
    }
  });

  server.registerTool("infer_asn1_definition", {
    title: "Infer ASN.1 definitions from unknown structures",
    description: "Group distinct binary samples, propose types from at least ten, and check holdout and negative samples. Returns reviewable ASN.1 and JSON. Rescan only when explicitly requested.",
    inputSchema: inference.shape,
  }, async (input, extra) => jsonToolResult(await inferDefinition(input, extra.signal)));

  server.registerTool("compare_asn1_resolver", {
    title: "Compare Radar and Resolver candidates",
    description: "Compare a single DER element with every matching Resolver type via Radar's Node adapter. The independent structural ranking does not change Radar confidence.",
    inputSchema: {
      ...source.shape, ...schemaOptions.shape,
      resolverDefinitions: z.array(z.string().min(1)).optional().describe("Resolver syntax, independent of Radar sources."),
      resolverPki: z.boolean().default(true), includeNode: z.boolean().default(false),
    },
  }, async input => {
    const bytes = dataBytes(input);
    const read = readElement(bytes);
    if (read.status !== "complete" || read.end !== bytes.length) throw new Error("Resolver comparison requires one complete DER element.");
    const { createResolver, toResolverNode } = await import("@pkistudio/asn1radar/resolver");
    const resolve = createResolver({ sources: input.resolverDefinitions, profile: input.resolverPki ? "pki" : undefined });
    return jsonToolResult({
      radar: compile(input)?.resolve(bytes, { segment: 0, start: 0n, end: BigInt(bytes.length) }) ?? [],
      resolver: resolve(bytes), node: input.includeNode ? toResolverNode(read.node, bytes) : undefined,
    });
  });
}
