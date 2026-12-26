import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { DerEditorParsedNode } from "@pkistudio/dereditor/core";
import { createRequire } from "node:module";
import { z } from "zod";
import { oidFromBytes } from "./oid.js";
import { loadOidNames, readAsn1Document } from "./pkistudio.js";
import { inputFormat, jsonToolResult, oidOptions, rangeOptions } from "./wire.js";

export const profileNames = ["components", "x509", "pkcs10", "pkcs8", "cms"] as const;
type Profile = typeof profileNames[number];
type Module = { name: string; types: { name: string; type: unknown }[] };
type Corpus = { modules: Module[] };
type Target = { module: Module; definition: Module["types"][number] };
type Result = Record<string, unknown>;

// ASN.1 Resolver publishes a CommonJS core without TypeScript declarations.
const resolver = createRequire(import.meta.url)("@pkistudio/asn1resolver") as {
  pkiComponentDefinition: string;
  pkiProfileTypeNames: Record<Profile, readonly string[]>;
  parseAsn1DefinitionCorpus(source: string): Corpus;
  createPkiComponentCorpus(): Corpus;
  createSchemaCorpus(modules: Module[]): Corpus;
  listSchemaTargets(corpus: Corpus): Target[];
  getPkiProfileTypeNames(profiles: Profile[]): string[];
  derEditorNodeToTlvNode(node: DerEditorParsedNode, options: { oidResolver: Readonly<Record<string, string>> }): Tlv;
  createCandidateReportFromNodes(nodes: Tlv[], options: Result): Result;
  createPkiCandidateReportFromNodes(nodes: Tlv[], options: Result): Result;
  matchType(node: Tlv, type: unknown, module: Module, schemaPath: string, nodePath: string, corpus: Corpus): Result;
  extractDerFeatures(node: Tlv): Result;
  createAnnotatedTree(node: Tlv, candidate: unknown): Result[];
};

const record = z.record(z.string(), z.unknown());
const corpusFile = z.object({
  version: z.literal(1),
  corpora: z.array(z.object({
    name: z.string().trim().min(1), sourceName: z.string().trim().optional(),
    sourceText: z.string().refine(text => text.trim().length > 0), builtin: z.boolean().optional(),
  })),
});
const definitions = z.object({
  definition: z.string().min(1).optional(), definitions: z.array(z.string().min(1)).optional(),
  includeBuiltIn: z.boolean().optional().describe("Include PkiComponents in addition to custom sources. Defaults to true only without custom definitions."),
  corpora: z.union([corpusFile, z.string()]).optional().describe("Version 1 Resolver corpora file as an object or JSON text."),
});
const fragment = z.object({
  data: z.string().min(1).optional(), format: inputFormat.optional(), ...rangeOptions,
  nodes: z.union([record, z.array(record).min(1)]).optional().describe("Instead of data, pass one or more neutral TLV nodes from includeNodes."),
  ...oidOptions,
});
const options = z.object({
  ...fragment.shape, ...definitions.shape, profiles: z.array(z.enum(profileNames)).optional(),
  maxResults: z.number().int().nonnegative().default(10), minScore: z.number().min(0).max(1).optional(),
  includeTypes: z.array(z.string().min(1)).optional(), excludeTypes: z.array(z.string().min(1)).optional(),
  includeNodes: z.boolean().default(false), includeSubtrees: z.boolean().default(false),
  includeEmptySubtrees: z.boolean().default(false), maxSubtreeDepth: z.number().int().nonnegative().default(3),
  maxSubtreeReports: z.number().int().nonnegative().default(20),
  context: z.unknown().optional().describe("Reserved Resolver context, passed through unchanged."),
});

function readCorpus(input: z.input<typeof definitions>) {
  const file = input.corpora === undefined ? undefined :
    corpusFile.parse(typeof input.corpora === "string" ? JSON.parse(input.corpora) : input.corpora);
  const entries = (file?.corpora ?? []).map(entry => ({
    ...entry, sourceName: entry.sourceName || "corpora.json", builtin: entry.builtin ?? false,
  }));
  const extra = [...(input.definition ? [input.definition] : []), ...(input.definitions ?? [])];
  for (const [i, sourceText] of extra.entries()) {
    entries.push({ name: "Definition " + (i + 1), sourceName: "definition-" + (i + 1) + ".asn1", sourceText, builtin: false });
  }
  const builtin = resolver.pkiComponentDefinition;
  if ((input.includeBuiltIn ?? (!file && !entries.length)) && !entries.some(e => e.sourceText === builtin)) {
    entries.unshift({ name: "PkiComponents", sourceName: "Built-in PkiComponents", sourceText: builtin, builtin: true });
  }
  const names = new Set<string>();
  const modules = entries.flatMap(entry => {
    const name = entry.name.toLowerCase();
    if (names.has(name)) throw new Error("Duplicate corpus name: " + entry.name);
    names.add(name);
    const corpus = entry.sourceText === builtin ? resolver.createPkiComponentCorpus() : resolver.parseAsn1DefinitionCorpus(entry.sourceText);
    if (!corpus.modules.length) throw new Error("No ASN.1 module in " + entry.sourceName);
    return corpus.modules;
  });
  const includesPki = entries.some(entry => entry.sourceText === builtin);
  return {
    corpus: !includesPki ? "custom-definitions" : entries.length === 1 ? "built-in-pki-components" : "combined",
    schemaCorpus: resolver.createSchemaCorpus(modules), file: { version: 1, corpora: entries },
  };
}

// Accept both JSON arrays and JSON.stringify(Uint8Array)'s numeric-key object
// format from earlier versions. Do not parse DER again when handed neutral TLVs.
const octet = z.number().int().min(0).max(255);
const bytes = z.union([z.array(octet), z.record(z.string().regex(/^(0|[1-9]\d*)$/), octet)]).transform(value => {
  if (!Array.isArray(value) && Object.keys(value).some((key, i) => String(i) !== key)) throw new Error("Non-contiguous byte indexes.");
  return Uint8Array.from(Object.values(value));
});
const neutral = z.object({
  id: z.union([z.string(), z.number().int()]).transform(String).optional(),
  tagClass: z.enum(["universal", "application", "context", "private"]), tagNumber: z.number().int().nonnegative(),
  constructed: z.boolean(), tagName: z.string().optional(), valueBytes: bytes.optional(), encodedBytes: bytes.optional(),
  value: z.string().optional(), oid: z.string().optional(), oidName: z.string().optional(),
  children: z.array(z.unknown()).optional(), start: z.number().int().nonnegative().optional(),
  end: z.number().int().nonnegative().optional(), encapsulated: z.boolean().optional(), indefinite: z.boolean().optional(),
});
type Tlv = Omit<z.output<typeof neutral>, "children"> & { children: Tlv[] };

function hydrate(value: unknown, depth = 0): Tlv {
  if (depth > 256) throw new Error("Neutral TLV exceeds depth 256.");
  const node = neutral.parse(value);
  if (node.start !== undefined && node.end !== undefined && node.start > node.end) throw new Error("Invalid TLV range.");
  return { ...node, children: (node.children ?? []).map(child => hydrate(child, depth + 1)) };
}

function readNodes(input: z.input<typeof fragment>) {
  if ((input.nodes === undefined) === (input.data === undefined)) throw new Error("Supply exactly one of data or nodes.");
  const names = loadOidNames(input.oidNames, input.useBuiltInOidNames);
  const nodes = input.nodes === undefined ?
    readAsn1Document({ ...input, data: input.data! }).nodes.map(n => resolver.derEditorNodeToTlvNode(n, { oidResolver: names })) :
    (Array.isArray(input.nodes) ? input.nodes : [input.nodes]).map(n => hydrate(n));
  function annotateOid(node: Tlv) {
    if (node.tagClass === "universal" && node.tagNumber === 6 && node.valueBytes) {
      const oid = oidFromBytes(node.valueBytes);
      node.oidName = names[oid] ?? (node.oid === oid ? node.oidName : undefined);
      node.oid = node.value = oid;
    }
    node.children.forEach(annotateOid);
  }
  nodes.forEach(annotateOid);
  return nodes;
}

function selectNode(input: z.input<typeof fragment> & { nodeId?: string }) {
  const nodes = readNodes(input);
  if (input.nodeId === undefined && nodes.length === 1) return nodes[0];
  if (input.nodeId === undefined) throw new Error("Specify nodeId when supplying multiple roots.");
  function find(list: Tlv[]): Tlv | undefined {
    for (const node of list) {
      if (node.id === input.nodeId) return node;
      const match = find(node.children);
      if (match) return match;
    }
  }
  const selected = find(nodes);
  if (!selected) throw new Error("Unknown TLV node ID.");
  return selected;
}

type SiftInput = z.input<typeof options>;

function sift(input: SiftInput, pki: boolean) {
  const { corpus, schemaCorpus } = readCorpus(input);
  const reportOptions = {
    schemaCorpus, profiles: input.profiles, maxResults: input.maxResults, minScore: input.minScore,
    includeTypes: input.includeTypes, excludeTypes: input.excludeTypes, includeNodes: input.includeNodes,
    includeSubtrees: input.includeSubtrees, includeEmptySubtrees: input.includeEmptySubtrees,
    maxSubtreeDepth: input.maxSubtreeDepth, maxSubtreeReports: input.maxSubtreeReports, context: input.context,
  };
  const report = pki || input.profiles ? resolver.createPkiCandidateReportFromNodes : resolver.createCandidateReportFromNodes;
  return {
    packageName: "@pkistudio/asn1resolver", corpus, profiles: input.profiles ?? [],
    includedProfileTypes: input.profiles ? resolver.getPkiProfileTypeNames(input.profiles) : undefined,
    ...report(readNodes(input), reportOptions),
  };
}

export async function siftAsn1DefinitionCandidates(input: SiftInput) {
  return sift(input, false);
}

export async function siftPkiAsn1DefinitionCandidates(input: SiftInput) {
  return sift(input, true);
}

const rankers = [
  { name: "sift_asn1_definition_candidates", title: "Sift ASN.1 definition candidates", corpus: "Custom or built-in PKI definitions, optionally combined.", run: siftAsn1DefinitionCandidates },
  { name: "sift_pki_asn1_definition_candidates", title: "Sift PKI ASN.1 definition candidates", corpus: "Filter any corpus by PKI profiles.", run: siftPkiAsn1DefinitionCandidates },
];

export function listAsn1DefinitionSifterFeatures() {
  return {
    packageName: "@pkistudio/asn1resolver",
    scope: "Rank ASN.1 definition candidates with evidence, diagnostics and ambiguity notes.",
    tools: rankers.map(({ name, corpus }) => ({ name, corpus })),
    pkiProfiles: resolver.pkiProfileTypeNames, options: Object.keys(options.shape),
    relatedTools: ["inspect_asn1_definitions", "match_asn1_type", "inspect_asn1_node"],
  };
}

export function registerSifterTools(server: McpServer) {
  for (const { name, title, corpus, run } of rankers) {
    server.registerTool(name, { title, description: "Rank candidates for data or reusable TLVs. " + corpus, inputSchema: options.shape },
      async input => jsonToolResult(await run(input)));
  }
  server.registerTool("list_asn1_definition_sifter_features", {
    title: "List ASN.1 Resolver features", description: "List PKI profiles and candidate report options.", inputSchema: {},
  }, async () => jsonToolResult(listAsn1DefinitionSifterFeatures()));

}

export function registerResolverTools(server: McpServer) {
  server.registerTool("inspect_asn1_definitions", {
    title: "Inspect and export Resolver definitions",
    description: "Parse Resolver modules without data. List targets and export version 1 corpora with their source names and text. Defaults to built-in PKI.",
    inputSchema: definitions.shape,
  }, async input => {
    const { schemaCorpus, file } = readCorpus(input);
    return jsonToolResult({
      ...schemaCorpus,
      targets: resolver.listSchemaTargets(schemaCorpus).map(({ module, definition }) => ({ moduleName: module.name, typeName: definition.name })),
      corpora: file, corporaJson: JSON.stringify(file, null, 2),
    });
  });
  const selection = { ...fragment.shape, nodeId: z.string().optional() };
  server.registerTool("match_asn1_type", {
    title: "Match one Resolver type",
    description: "Report raw score, paths, possible, evidence and mismatch diagnostics even for a zero-score type.",
    inputSchema: {
      ...selection, ...definitions.shape, typeName: z.string().min(1), moduleName: z.string().min(1).optional(),
      schemaPath: z.string().optional(), nodePath: z.string().optional(),
    },
  }, async input => {
    const { schemaCorpus } = readCorpus(input);
    const targets = resolver.listSchemaTargets(schemaCorpus).filter(({ module, definition }) =>
      definition.name === input.typeName && (!input.moduleName || module.name === input.moduleName));
    if (targets.length !== 1) throw new Error(targets.length ? "Ambiguous type. Specify a unique moduleName." : "Unknown ASN.1 type.");
    const [{ module, definition }] = targets;
    const result = resolver.matchType(selectNode(input), definition.type, module, input.schemaPath ?? definition.name, input.nodePath ?? "$", schemaCorpus);
    return jsonToolResult({ typeName: definition.name, moduleName: module.name, ...result });
  });

  server.registerTool("inspect_asn1_node", {
    title: "Inspect TLV features and annotations",
    description: "Extract Resolver features without ranking. Optionally re-annotate the node with an existing candidate and its matchedPaths.",
    inputSchema: {
      ...selection,
      candidate: z.object({ typeName: z.string(), matchedPaths: z.array(z.object({ nodePath: z.string(), schemaPath: z.string() })) }).optional(),
    },
  }, async input => {
    const node = selectNode(input);
    return jsonToolResult({
      features: resolver.extractDerFeatures(node),
      annotatedTree: input.candidate ? resolver.createAnnotatedTree(node, input.candidate) : undefined,
    });
  });
}
