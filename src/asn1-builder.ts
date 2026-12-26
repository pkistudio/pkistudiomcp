import {
  bytesToHex,
  encodeValue,
  resolveDefinedType,
  resolveObjectIdentifierName,
  type Asn1Type,
  type ChoiceInput,
  parseAsn1Definition,
  validateInstance,
  validateSchemaModule,
  type Asn1SchemaModule,
  type SchemaDiagnostic,
  type InstanceDiagnostic,
} from "@pkistudio/derbuilder/core";

import { z } from "zod";
import { encodeOidBytes } from "./oid.js";
import { summarizeAsn1 } from "./pkistudio.js";

type OutputEncoding = "hex" | "base64";

type Diagnostic = SchemaDiagnostic | InstanceDiagnostic;

type SchemaInput = {
  definition?: string;
  schema?: unknown;
};

type ParseDefinitionInput = {
  definition: string;
};

type ValidateSchemaInput = SchemaInput;

type ValidateInstanceInput = SchemaInput & {
  typeName: string;
  input: unknown;
};

type CreateInstanceInput = ValidateInstanceInput & {
  encoding?: OutputEncoding;
  includeDerSummary?: boolean;
};

const SUPPORTED_FEATURES = {
  schemaKinds: [
    "BOOLEAN",
    "INTEGER",
    "BIT STRING",
    "OCTET STRING",
    "NULL",
    "OBJECT IDENTIFIER",
    "UTF8String",
    "PrintableString",
    "IA5String",
    "UTCTime",
    "GeneralizedTime",
    "ENUMERATED",
    "SEQUENCE",
    "SET",
    "CHOICE",
    "SEQUENCE OF",
    "SET OF",
    "defined type references",
    "low-form context-specific EXPLICIT and IMPLICIT tags",
    "EXPLICIT TAGS, IMPLICIT TAGS, and AUTOMATIC TAGS module defaults",
    "DEFAULT fields for BOOLEAN, INTEGER, and ENUMERATED values",
  ],
  inputShapes: [
    "Constructed values as JSON objects",
    "CHOICE values as { selected, value }",
    "SEQUENCE OF and SET OF values as arrays",
    "BIT STRING values as byte input or { bytes, unusedBits }",
    "OCTET STRING values as compact HEX, byte arrays, { hex }, { utf8 }, or { base64 }",
    "OBJECT IDENTIFIER values as dotted decimal text, built-in PKI names, or schema-provided oidNames",
  ],
  knownLimitations: [
    "constraints",
    "extension markers",
    "parameterized types",
    "value assignments",
    "ASN.1 macros",
    "full module imports",
    "high-tag-number forms above context-specific tag 30",
    "browser app embedding or viewer UI exposure",
  ],
};

export function parseAsn1DefinitionTool(input: ParseDefinitionInput) {
  const schema = parseAsn1Definition(input.definition);
  const schemaDiagnostics = validateSchemaModule(schema);

  return {
    schema,
    moduleName: schema.name,
    typeNames: getTypeNames(schema),
    schemaDiagnostics,
    hasErrors: hasDiagnosticErrors(schemaDiagnostics),
  };
}

export function validateAsn1Schema(input: ValidateSchemaInput) {
  const schema = readSchema(input);
  const schemaDiagnostics = validateSchemaModule(schema);

  return {
    moduleName: schema.name,
    typeNames: getTypeNames(schema),
    schemaDiagnostics,
    hasErrors: hasDiagnosticErrors(schemaDiagnostics),
  };
}

export function validateAsn1Instance(input: ValidateInstanceInput) {
  const schema = readSchema(input);
  const schemaDiagnostics = validateSchemaModule(schema);
  const instanceDiagnostics = validateInstance(schema, input.typeName, input.input);

  return {
    moduleName: schema.name,
    typeName: input.typeName,
    typeNames: getTypeNames(schema),
    schemaDiagnostics,
    instanceDiagnostics,
    hasErrors: hasDiagnosticErrors([...schemaDiagnostics, ...instanceDiagnostics]),
  };
}

export function createAsn1Instance(input: CreateInstanceInput) {
  const schema = readSchema(input);
  const schemaDiagnostics = validateSchemaModule(schema);

  if (hasDiagnosticErrors(schemaDiagnostics)) {
    return {
      built: false,
      moduleName: schema.name,
      typeName: input.typeName,
      typeNames: getTypeNames(schema),
      schemaDiagnostics,
      instanceDiagnostics: [],
      hasErrors: true,
    };
  }

  const instanceDiagnostics = validateInstance(schema, input.typeName, input.input);

  if (hasDiagnosticErrors(instanceDiagnostics)) {
    return {
      built: false,
      moduleName: schema.name,
      typeName: input.typeName,
      typeNames: getTypeNames(schema),
      schemaDiagnostics,
      instanceDiagnostics,
      hasErrors: true,
    };
  }

  const der = encodeBuilderValue(schema, resolveDefinedType(schema, input.typeName), input.input);
  const encoding = input.encoding ?? "hex";
  const data = encodeBytes(der, encoding);

  return {
    built: true,
    moduleName: schema.name,
    typeName: input.typeName,
    length: der.length,
    encoding,
    data,
    schemaDiagnostics,
    instanceDiagnostics,
    hasErrors: false,
    derSummary: input.includeDerSummary ? summarizeAsn1({ data, format: encoding }) : undefined,
  };
}

export function listAsn1BuilderFeatures() {
  return {
    packageName: "@pkistudio/derbuilder",
    scope: "Build DER instances from a supported ASN.1 definition subset or Schema Model JSON.",
    supported: SUPPORTED_FEATURES,
  };
}

export function readSchema(input: SchemaInput): Asn1SchemaModule {
  if (input.schema) return normalizeSchema(input.schema);
  if (input.definition) return parseAsn1Definition(input.definition);
  throw new Error("Provide either definition or schema.");
}

// The upstream validators take a typed model. Check the recursive shape
// before passing user JSON to them, keeping host-specific metadata intact.
const namedNumbers = z.array(z.looseObject({ name: z.string(), value: z.number().int() }));
const typeModel: z.ZodType<Asn1Type> = z.lazy(() => {
  const fields = z.array(z.looseObject({
    name: z.string(), type: typeModel, optional: z.boolean().optional(), defaultValue: z.unknown().optional(),
  }));
  return z.discriminatedUnion("kind", [
    z.looseObject({ kind: z.enum(["boolean", "bitString", "octetString", "null", "objectIdentifier", "utf8String", "printableString", "ia5String", "utcTime", "generalizedTime"]) }),
    z.looseObject({ kind: z.literal("integer"), values: namedNumbers.optional() }),
    z.looseObject({ kind: z.literal("enumerated"), values: namedNumbers }),
    z.looseObject({ kind: z.literal("defined"), typeName: z.string() }),
    z.looseObject({ kind: z.literal("tagged"), type: typeModel, tag: z.looseObject({
      class: z.literal("context"), number: z.number().int(), mode: z.enum(["implicit", "explicit"]),
    }) }),
    z.looseObject({ kind: z.enum(["sequence", "set"]), fields }),
    z.looseObject({ kind: z.literal("choice"), alternatives: fields }),
    z.looseObject({ kind: z.enum(["sequenceOf", "setOf"]), elementType: typeModel }),
  ]);
});

export function readType(value: unknown) {
  return typeModel.parse(value);
}

const schemaModel = z.looseObject({
  name: z.string(), tagDefault: z.enum(["explicit", "implicit", "automatic"]),
  types: z.array(z.looseObject({ name: z.string(), type: typeModel })),
  oidNames: z.record(z.string(), z.string()).optional(),
});

function normalizeSchema(schema: unknown): Asn1SchemaModule {
  return schemaModel.parse(schema);
}

function getTypeNames(schema: Asn1SchemaModule): string[] {
  return schema.types.map((definition) => definition.name);
}

function encodeBytes(bytes: Uint8Array, encoding: OutputEncoding): string {
  if (encoding === "base64") return Buffer.from(bytes).toString("base64");
  return bytesToHex(bytes);
}

function hasDiagnosticErrors(diagnostics: Diagnostic[]): boolean {
  return diagnostics.some((diagnostic) => diagnostic.severity === "error");
}

// DER Builder 0.1.1 truncates the combined first OID arcs and uses signed
// shifts for later ones. Frame constructed values after encoding their children
// so IMPLICIT tags, SET sorting and long lengths see the corrected bytes.
function encodeBuilderValue(schema: Asn1SchemaModule, type: Asn1Type, input: unknown): Uint8Array {
  const next = (type: Asn1Type, value: unknown) => encodeBuilderValue(schema, type, value);
  function frame(tag: number, contents: Uint8Array) {
    // Reuse Builder's DER length encoding. All supported identifiers here are one octet.
    const tlv = encodeValue(schema, { kind: "octetString" }, contents);
    tlv[0] = tag;
    return tlv;
  }
  function container(parts: Uint8Array[], set: boolean) {
    if (set) parts.sort(Buffer.compare);
    return frame(set ? 0x31 : 0x30, Buffer.concat(parts));
  }

  switch (type.kind) {
    case "objectIdentifier":
      return frame(6, encodeOidBytes(resolveObjectIdentifierName(input as string, schema.oidNames)));
    case "defined":
      return next(resolveDefinedType(schema, type.typeName), input);
    case "tagged": {
      const inner = next(type.type, input);
      const tag = type.tag.number;
      if (type.tag.class !== "context" || !Number.isInteger(tag) || tag < 0 || tag > 30) throw new Error("Unsupported context tag.");
      if (type.tag.mode === "explicit") return frame(0xa0 | tag, inner);
      inner[0] = 0x80 | (inner[0] & 0x20) | tag;
      return inner;
    }
    case "choice": {
      const { selected, value } = input as ChoiceInput;
      const item = type.alternatives.find(field => field.name === selected);
      if (!item) throw new Error("Unknown CHOICE alternative.");
      return next(item.type, value);
    }
    case "sequenceOf": case "setOf":
      return container((input as unknown[]).map(value => next(type.elementType, value)), type.kind === "setOf");
    case "sequence": case "set": {
      const parts: Uint8Array[] = [];
      for (const field of type.fields) {
        const value = (input as Record<string, unknown>)[field.name];
        if (value === undefined) continue; // required fields were checked by validateInstance
        if ("defaultValue" in field) {
          // Builder knows how to compare named INTEGER/ENUMERATED defaults.
          const one = encodeValue(schema, { kind: "sequence", fields: [field] }, input);
          if (one.length === 2) continue;
        }
        parts.push(next(field.type, value));
      }
      return container(parts, type.kind === "set");
    }
    default:
      return encodeValue(schema, type, input);
  }
}
