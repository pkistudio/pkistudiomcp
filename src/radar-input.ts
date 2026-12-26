import {
  compileSchema, decodeFinding, readElement, type CompiledSchema, type Finding, type Input, type Range,
} from "@pkistudio/asn1radar";
import { z } from "zod";
import { decodeInputBytes } from "./pkistudio.js";
import { encoded, inputFormat, outputEncoding } from "./wire.js";

const count = z.number().int().nonnegative();
const position = z.union([count, z.string().regex(/^(0|[1-9]\d{0,127})$/)]);
const positive = z.number().int().positive().optional();
export const limits = z.strictObject({
  maxElementBytes: z.number().int().min(1).max(0x40000000).optional(),
  maxDepth: positive, maxNodes: positive, maxPending: positive, maxTagOctets: positive,
  maxLengthOctets: positive, maxWorkPerKiB: positive, maxTypes: positive,
});
export const mode = z.enum(["der", "ber"]);
export const roots = z.enum(["sequence", "containers", "schema", "all"]);
export const level = z.enum(["fast", "standard", "deep"]);
export const identifier = z.object({
  tagClass: z.enum(["universal", "application", "context", "private"]), tagNumber: count, constructed: z.boolean(),
});
export const schemaOptions = z.object({
  profile: z.enum(["pki", "none"]).default("pki"),
  sources: z.array(z.object({ name: z.string().min(1), text: z.string().min(1) })).optional(),
  useIndex: z.boolean().default(true),
});
export function compile(input: z.output<typeof schemaOptions>): CompiledSchema | undefined {
  if (input.profile === "none" && !input.sources?.length) return;
  return compileSchema({ sources: input.sources, profile: input.profile === "pki" ? "pki" : undefined, useIndex: input.useIndex });
}

const format = inputFormat.or(z.literal("utf8")).optional().describe("Use utf8 for mixed logs, PDF text or PEM with physical offsets. Use hex or base64 for binary files.");
export const source = z.object({ data: z.string().min(1), format });
const chunks = z.array(z.discriminatedUnion("kind", [
  source.extend({ kind: z.literal("bytes") }),
  z.strictObject({ kind: z.literal("gap"), missingBytes: position.optional().describe("Omit for an unknown gap (new segment).") }),
])).min(1);
export const streamSource = z.object({
  data: source.shape.data.optional(), format, chunks: chunks.optional().describe("Ordered byte chunks and gaps instead of data. Each byte chunk is independently decoded."),
});

export function dataBytes({ data, format }: z.output<typeof source>) {
  if (format === "utf8") return new TextEncoder().encode(data);
  if (!format || format === "auto") {
    format = data.includes("-----BEGIN ") ? "pem" : /^(?:0x|[a-f0-9\s,:-])+$/i.test(data) ? "hex" : "base64";
  }
  return decodeInputBytes(data, format).bytes;
}

export function* inputs(input: z.output<typeof streamSource>): Generator<Input> {
  if ((input.data === undefined) === (input.chunks === undefined)) throw new Error("Provide one of data or chunks.");
  const parts = input.chunks ?? [{ kind: "bytes" as const, data: input.data!, format: input.format }];
  for (const part of parts) {
    if (part.kind === "gap") {
      yield { kind: "gap", missingBytes: part.missingBytes === undefined ? undefined : BigInt(part.missingBytes) };
    } else {
      const bytes = dataBytes({ ...part, format: part.format ?? input.format });
      // Yield bounded blocks even when the transport supplied one large string.
      for (let i = 0; i < bytes.length; i += 65536) yield { kind: "bytes", bytes: bytes.subarray(i, i + 65536) };
    }
  }
}

export async function* stream(input: z.output<typeof streamSource>, signal: AbortSignal) {
  for (const part of inputs(input)) {
    signal.throwIfAborted();
    yield part;
    await new Promise<void>(resolve => setImmediate(resolve));
  }
}

// Copy only a contiguous interval in a single segment. Missing bytes are
// positions, not buffers. No allocation is driven by a supplied bigint.
export function readRange(input: z.output<typeof streamSource>, range: Range, allowShortRead = false) {
  let segment = 0;
  let offset = 0n;
  const parts: Uint8Array[] = [];
  for (const part of inputs(input)) {
    if (part.kind === "gap") {
      if (part.missingBytes === undefined) { segment++; offset = 0n; }
      else offset += part.missingBytes;
    } else {
      const end = offset + BigInt(part.bytes.length);
      if (segment === range.segment && end > range.start && offset < range.end) {
        const start = range.start > offset ? range.start - offset : 0n;
        parts.push(part.bytes.subarray(Number(start), range.end < end ? Number(range.end - offset) : undefined));
      }
      offset = end;
    }
    if (segment > range.segment || (segment === range.segment && offset >= range.end)) break;
  }
  const value = Buffer.concat(parts);
  if (range.end <= range.start || (!allowShortRead && BigInt(value.length) !== range.end - range.start)) {
    throw new Error("Range crosses a gap or lies outside the supplied input.");
  }
  return Uint8Array.from(value);
}

export function fileName(finding: Finding) {
  const name = [finding.segment, finding.start, finding.end, finding.decoded?.encoding].filter(v => v !== undefined).join("-");
  return name + (finding.der === "nonDer" || (finding.mode === "ber" && finding.der !== "validated") ? ".ber" : ".der");
}

const range = { start: position, end: position, expectedEnd: position.optional() };
const findingInput = z.object({
  ...range, id: z.string(), segment: count, mode, status: z.literal("complete"), root: identifier,
  der: z.enum(["structural", "validated", "nonDer", "unknown"]),
  decoded: z.object({ ...range, encoding: outputEncoding, fieldStart: position, fieldEnd: position }).optional(),
});
export const extraction = z.object({
  ...streamSource.shape, finding: findingInput, encoding: outputEncoding.default("base64"), limits: limits.optional(),
});

export function extract(input: z.output<typeof extraction>) {
  const { decoded, ...info } = input.finding;
  const finding: Finding = {
    ...info, start: BigInt(info.start), end: BigInt(info.end), expectedEnd: undefined,
    decoded: decoded && {
      encoding: decoded.encoding, start: BigInt(decoded.start), end: BigInt(decoded.end),
      fieldStart: BigInt(decoded.fieldStart), fieldEnd: BigInt(decoded.fieldEnd),
    },
    candidates: [], reasons: [],
  };
  const d = finding.decoded;
  if (d && (d.start >= d.end || d.fieldStart > finding.start || d.fieldEnd < finding.end)) throw new Error("Inconsistent decoded finding range.");
  const bytes = decodeFinding(readRange(input, finding), finding);
  const checked = readElement(bytes, { mode: finding.mode, limits: input.limits });
  if (checked.status !== "complete" || checked.end !== bytes.length || checked.node.tagNumber !== finding.root.tagNumber ||
    checked.node.tagClass !== finding.root.tagClass || checked.node.constructed !== finding.root.constructed) {
    throw new Error("Source does not contain a complete TLV matching this finding.");
  }
  return { id: finding.id, filename: fileName(finding), ...encoded(bytes, input.encoding) };
}
