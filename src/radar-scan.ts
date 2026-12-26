import { DEFAULT_LIMITS, discoverStream, type ScanEvent, type Summary } from "@pkistudio/asn1radar";
import { z } from "zod";
import { compile, fileName, level, limits, mode, roots, schemaOptions, stream, streamSource } from "./radar-input.js";
import { encoded, outputEncoding, stringify } from "./wire.js";

const confidence = { low: 1, medium: 2, high: 3 };
export const scanOptions = z.object({
  ...streamSource.shape, ...schemaOptions.shape,
  mode: mode.default("der"), level: level.default("standard"), roots: roots.default("containers"),
  partials: z.boolean().default(false), limits: limits.optional(),
  minConfidence: z.enum(["low", "medium", "high"]).optional().describe("Only hits with a matching candidate and relations between visible hits."),
  reportFormat: z.enum(["json", "ndjson"]).default("json"),
  includeBytes: z.boolean().default(false).describe("Return a separate copy of each hit in this page. Partial fragments are never files."),
  encoding: outputEncoding.default("base64"),
  eventOffset: z.number().int().nonnegative().default(0),
  maxEvents: z.number().int().positive().max(10000).default(1000),
  progress: z.boolean().default(false).describe("With an MCP progress token, stream metadata events as progress notifications."),
});

type Copy = ReturnType<typeof encoded> & { id: string; filename?: string };
type Notify = (event: ScanEvent) => Promise<void>;

// Match the CLI's confidence filter. Raw and decoded intervals use distinct
// coordinate systems. Forget children once no accepted parent can reach them.
function filterHits(input: z.output<typeof scanOptions>) {
  const raw = new Map<string, bigint>();
  const text = new Map<string, bigint>();
  const span = BigInt(input.limits?.maxElementBytes ?? DEFAULT_LIMITS.maxElementBytes);
  let segment = 0;
  let field: bigint | undefined;
  return (event: ScanEvent) => {
    if (!input.minConfidence) return true;
    if (event.kind === "relation") {
      return [raw, text].some(ids => ids.has(event.parentId) && ids.has(event.childId));
    }
    if (event.kind !== "hit") return true;
    const f = event.finding;
    if (segment !== f.segment) {
      raw.clear();
      text.clear();
      segment = f.segment;
    }
    if (f.decoded && field !== f.decoded.fieldStart) {
      text.clear();
      field = f.decoded.fieldStart;
    }
    const ids = f.decoded ? text : raw;
    const end = f.decoded?.end ?? f.end;
    for (const [key, until] of ids) {
      if (until > end - span) break;
      ids.delete(key);
    }
    const threshold = confidence[input.minConfidence];
    if (!f.candidates.some(c => confidence[c.confidence] >= threshold)) return false;
    ids.set(f.id, end);
    return true;
  };
}

export async function scanInput(input: z.output<typeof scanOptions>, signal: AbortSignal, notify?: Notify) {
  const schema = compile(input);
  const scan = discoverStream(stream(input, signal), {
    schema, mode: input.mode, level: input.level, roots: input.roots, limits: input.limits,
    partials: input.partials, includeBytes: input.includeBytes,
  });
  const visible = filterHits(input);
  const events: ScanEvent[] = [];
  const files: Copy[] = [], fragments: Copy[] = [];
  let summary: (Summary & { emitted: bigint }) | undefined;
  let emitted = 0n;
  let total = 0, pageBytes = 0;
  const pageTarget = 8 * 1024 * 1024;
  for await (const event of scan) {
    signal.throwIfAborted();
    if (!visible(event)) continue;
    if (event.kind === "summary") {
      summary = { ...event, emitted };
      if (notify) await notify(summary);
      continue;
    }
    // Reports and notifications never contain the extracted bytes.
    const meta: ScanEvent = event.kind === "hit" ? { kind: "hit", finding: event.finding } : event;
    if (event.kind === "hit") emitted++;
    if (notify) await notify(meta);
    const index = total++;
    if (index < input.eventOffset || events.length >= input.maxEvents || pageBytes >= pageTarget) continue;
    events.push(meta);
    pageBytes += Buffer.byteLength(stringify(meta));
    if (event.kind === "hit" && event.bytes) {
      const f = event.finding;
      const copy = { id: f.id, ...encoded(event.bytes, input.encoding) };
      pageBytes += copy.data.length;
      if (f.status === "complete") files.push({ ...copy, filename: fileName(f) });
      else fragments.push(copy);
    }
  }
  if (!summary) throw new Error("Missing Radar stream summary.");
  const next = input.eventOffset + events.length;
  return {
    modules: schema?.modules ?? [], summary,
    page: { offset: input.eventOffset, count: events.length, total, nextEventOffset: next < total ? next : undefined },
    ...(input.reportFormat === "ndjson"
      ? { ndjson: [...events, summary].map(event => stringify(event)).join("\n") + "\n" }
      : { events }),
    ...(input.includeBytes ? { files, fragments } : {}),
  };
}
