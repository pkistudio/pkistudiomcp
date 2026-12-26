import { z } from "zod";

export const inputFormat = z.enum(["auto", "der", "ber", "pem", "base64", "headerless-pem", "hex"]);
export const outputEncoding = z.enum(["hex", "base64"]);
export const oidPattern = /^[012](?:\.\d+)+$/;
export const oidNames = z.record(z.string().regex(oidPattern), z.string());
export const oidOptions = {
  oidNames: oidNames.optional().describe("Per-call names keyed by dotted OID. Overrides the server dictionary."),
  useBuiltInOidNames: z.boolean().optional().describe("Set false to use only the per-call dictionary."),
};
export const rangeOptions = {
  offset: z.number().int().nonnegative().optional().describe("Start in decoded bytes, inclusive."),
  end: z.number().int().nonnegative().optional().describe("End in decoded bytes, exclusive."),
  validateRoundTrip: z.boolean().optional().describe("Reject byte changes on re-encoding (default true)."),
};

export function stringify(value: unknown, indent?: number) {
  return JSON.stringify(value, (_, v) => typeof v === "bigint" ? v.toString(10) : v, indent);
}

export function jsonToolResult(value: unknown) {
  return { content: [{ type: "text" as const, text: stringify(value, 2) }] };
}

export function hexBytes(text: string, allowEmpty = false): Uint8Array {
  const digits = text.trim().replace(/0x/gi, "").replace(/[\s,:-]/g, "");
  if ((!digits && !allowEmpty) || digits.length % 2 || /[^0-9a-f]/i.test(digits)) {
    throw new Error("Expected an even number of hexadecimal digits.");
  }
  // TypedArray#slice must copy when a downstream parser stores a field.
  return Uint8Array.from(Buffer.from(digits, "hex"));
}

export function base64Bytes(text: string): Uint8Array {
  const s = text.replace(/\s/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.length % 4 === 1 || (s.includes("=") && s.length % 4)) {
    throw new Error("Invalid standard Base64.");
  }
  return Uint8Array.from(Buffer.from(s, "base64"));
}

export function encoded(bytes: Uint8Array, encoding: "hex" | "base64" = "hex") {
  return { length: bytes.length, encoding, data: Buffer.from(bytes).toString(encoding) };
}
