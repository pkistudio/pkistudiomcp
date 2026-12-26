import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  findDefinitionBundleEntry, getDefinitionBundleSampleInputs, getDefinitionBundleUiProfiles,
  namedObjectDefinitionBundles, parseDefinitionBundleJsonWithDiagnostics, validateDefinitionBundle,
  type DefinitionBundle, type DefinitionBundleParseResult,
} from "@pkistudio/derbuilder/app";
import {
  builtInOidNames, exampleDefinition, exampleInput, exampleSchema, pkiComponentDefinition,
  parseAsn1Definition, resolveDefinedType, resolveObjectIdentifierName, type Asn1SchemaModule,
} from "@pkistudio/derbuilder/core";
import { z } from "zod";
import { createAsn1Instance, readSchema, readType } from "./asn1-builder.js";
import { jsonToolResult, oidPattern, outputEncoding } from "./wire.js";

const object = z.record(z.string(), z.unknown());
const bundleSource = z.object({
  bundle: z.union([z.string(), object]).optional().describe("A Definition Bundle JSON string or object."),
  namedObject: z.string().min(1).optional().describe("Bundled template ID instead of bundle."),
  entry: z.string().min(1).optional().describe("Entry ID or type name. Defaults to the entry matching the bundle ID, then the first entry."),
});

function parseBundle(input: z.output<typeof bundleSource>): DefinitionBundleParseResult {
  if ((input.bundle === undefined) === (input.namedObject === undefined)) throw new Error("Supply a bundle or a namedObject ID.");
  if (input.namedObject) {
    const bundle = namedObjectDefinitionBundles.find(item => item.id === input.namedObject);
    if (!bundle) throw new Error("Unknown NamedObject ID. See get_asn1_builder_catalog.");
    return { bundle, diagnostics: validateDefinitionBundle(bundle) };
  }
  return parseDefinitionBundleJsonWithDiagnostics(typeof input.bundle === "string" ? input.bundle : JSON.stringify(input.bundle));
}

function selectEntry(bundle: DefinitionBundle, key?: string) {
  if (!key) return findDefinitionBundleEntry(bundle, bundle.id) ?? bundle.entries[0];
  const selected = findDefinitionBundleEntry(bundle, key);
  if (!selected) throw new Error("Unknown bundle entry ID or type name.");
  return selected;
}

function initialValue(entry: DefinitionBundle["entries"][number]) {
  return "sampleInput" in entry ? entry.sampleInput : entry.defaultInput;
}

const schemaInput = { definition: z.string().min(1).optional(), schema: object.optional() };

export function registerBuilderTools(server: McpServer) {
  server.registerTool("get_asn1_builder_catalog", {
    title: "Browse DER Builder templates, examples and OID aliases",
    description: "List the NamedObject bundles, entry IDs and types, built-in OID aliases, and optionally the example and PKI definitions. Use inspect_asn1_bundle to load a template.",
    inputSchema: {
      includeExamples: z.boolean().default(false), includePkiDefinition: z.boolean().default(false),
      alias: z.string().min(1).optional(), oidNames: z.record(z.string(), z.string().regex(oidPattern)).optional().describe("Alias to dotted OID overrides."),
    },
  }, async input => {
    const resolved = input.alias && resolveObjectIdentifierName(input.alias, input.oidNames);
    const found = typeof resolved === "string" && oidPattern.test(resolved);
    return jsonToolResult({
      namedObjects: namedObjectDefinitionBundles.map(({ id, version, label, entries }) => ({
        id, version, label, entries: entries.map(({ id, typeName, label }) => ({ id, typeName, label })),
      })),
      builtInOidNames,
      resolution: input.alias ? { alias: input.alias, found, oid: found ? resolved : undefined } : undefined,
      ...(input.includeExamples ? { exampleDefinition, exampleSchema, exampleInput } : {}),
      pkiComponentDefinition: input.includePkiDefinition ? pkiComponentDefinition : undefined,
    });
  });

  server.registerTool("inspect_asn1_bundle", {
    title: "Validate and inspect a Definition Bundle",
    description: "Return bundle diagnostics with paths, the selected entry, per-type inputs, UI profiles and the original definition source.",
    inputSchema: bundleSource.shape,
  }, async input => {
    const { bundle, diagnostics } = parseBundle(input);
    if (!bundle) return jsonToolResult({ hasErrors: true, diagnostics });
    const selected = selectEntry(bundle, input.entry);
    return jsonToolResult({
      hasErrors: false, diagnostics, bundle, selected, schemaFormat: bundle.schema.format,
      input: initialValue(selected), sampleInputs: getDefinitionBundleSampleInputs(bundle),
      defaultInputs: Object.fromEntries(bundle.entries.filter(e => "defaultInput" in e).map(e => [e.typeName, e.defaultInput])),
      uiProfiles: getDefinitionBundleUiProfiles(bundle),
    });
  });

  server.registerTool("build_asn1_bundle", {
    title: "Build DER and save a Definition Bundle",
    description: "Use explicit input, sampleInput or defaultInput in that order. Preserve unrelated entries, profiles and custom metadata in the returned bundle JSON.",
    inputSchema: {
      ...bundleSource.shape, input: z.unknown().optional(), encoding: outputEncoding.default("hex"),
      ...schemaInput, uiProfile: object.optional(), includeDerSummary: z.boolean().optional(),
    },
  }, async input => {
    const { bundle, diagnostics } = parseBundle(input);
    if (!bundle) return jsonToolResult({ built: false, hasErrors: true, diagnostics });
    if (input.schema && input.definition) throw new Error("Provide only one replacement schema or definition.");
    const selected = selectEntry(bundle, input.entry);
    const value = input.input === undefined ? initialValue(selected) : input.input;
    if (value === undefined) throw new Error("This entry has no sample or default. Provide input.");
    let schema = bundle.schema;
    if (input.definition) {
      schema = { ...(schema.format === "asn1" ? schema : {}), format: "asn1", source: input.definition };
    } else if (input.schema) {
      schema = { ...(schema.format === "schema-model" ? schema : {}), format: "schema-model", schema: readSchema(input) };
    }
    // In Builder 0.1.1 two stock templates also advertise PKI component
    // examples absent from their module text. Only fill those exact stock
    // sources. Never inject definitions into a user's own schema.
    const supplementalTypes: string[] = [];
    const original = namedObjectDefinitionBundles.find(item => item.id === bundle.id)?.schema;
    if (schema.format === "asn1" && original?.format === "asn1" && original.source === schema.source &&
      ["certification-request", "certificate-list"].includes(bundle.id)) {
      const module = parseAsn1Definition(schema.source);
      const known = new Set(module.types.map(t => t.name));
      if (!known.has(selected.typeName)) {
        for (const type of parseAsn1Definition(pkiComponentDefinition).types) {
          if (!known.has(type.name) && bundle.entries.some(e => e.typeName === type.name)) {
            supplementalTypes.push(type.name);
            module.types.push(type);
          }
        }
        schema = { format: "schema-model", schema: module };
      }
    }
    const result = createAsn1Instance({
      ...(schema.format === "asn1" ? { definition: schema.source } : { schema: schema.schema }),
      typeName: selected.typeName, input: value, encoding: input.encoding, includeDerSummary: input.includeDerSummary,
    });
    const saved = {
      ...bundle, schema, entries: bundle.entries.map(entry => entry === selected ?
        { ...entry, sampleInput: value, ...(input.uiProfile ? { uiProfile: input.uiProfile } : {}) } : entry),
    };
    return jsonToolResult({ ...result, diagnostics, supplementalTypes, bundle: saved, bundleJson: JSON.stringify(saved, null, 2) });
  });

  server.registerTool("encode_asn1_value", {
    title: "Resolve a named type or encode an ASN.1 type model",
    description: "Supply typeName with a definition or schema, or a direct DER Builder type object. Omit input to get the resolved type alone.",
    inputSchema: {
      ...schemaInput, typeName: z.string().min(1).optional(), type: object.optional(),
      input: z.unknown().optional(), encoding: outputEncoding.default("hex"),
    },
  }, async input => {
    if (!!input.typeName === !!input.type) throw new Error("Specify either typeName or type.");
    const schema: Asn1SchemaModule = input.definition || input.schema ? readSchema(input) : { name: "Standalone", tagDefault: "explicit", types: [] };
    const type = input.type ? readType(input.type) : resolveDefinedType(schema, input.typeName!);
    if (input.input === undefined) return jsonToolResult({ type });
    let typeName = input.typeName ?? "StandaloneValue";
    if (input.type) {
      while (schema.types.some(t => t.name === typeName)) typeName += "X";
      schema.types = [...schema.types, { name: typeName, type }];
    }
    return jsonToolResult({ type, ...createAsn1Instance({ schema, typeName, input: input.input, encoding: input.encoding }) });
  });
}
