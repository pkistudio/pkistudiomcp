import { decodeOid } from "@pkistudio/asn1radar";
import { oidPattern } from "./wire.js";

// X.690 8.19: the combined first two arcs use the same base-128 representation
// as every subsequent arc. Never round an arc through a JS number.
export function encodeOidBytes(oid: string) {
  if (!oidPattern.test(oid)) throw new Error("Expected a dotted-decimal OBJECT IDENTIFIER.");
  const parts = oid.split(".");
  if (parts.some(part => part.length > 4096)) throw new Error("OID arc too long.");
  const arcs = parts.map(BigInt);
  if (arcs[0] < 2n && arcs[1] >= 40n) throw new Error("Second OID arc must be 0..39 for roots 0 and 1.");
  arcs[1] += 40n * arcs[0];
  const bytes: number[] = [];
  for (let i = 1; i < arcs.length; i++) {
    let n = arcs[i];
    const group = [Number(n & 127n)];
    while ((n >>= 7n) > 0n) group.push(128 | Number(n & 127n));
    for (let j = group.length - 1; j >= 0; j--) bytes.push(group[j]);
  }
  return Uint8Array.from(bytes);
}

export function oidFromBytes(bytes: Uint8Array): string {
  // Radar limits its diagnostic form to 256 octets. Preserve the previous
  // general-purpose tool's support for longer OIDs with many short arcs.
  if (bytes.length <= 256) {
    const oid = decodeOid(bytes);
    if (!oid) throw new Error("Invalid OBJECT IDENTIFIER value.");
    return oid;
  }
  const arcs: bigint[] = [];
  let n = 0n, size = 0;
  for (const b of bytes) {
    if (!size && b === 128) throw new Error("Non-minimal OID arc.");
    if (++size > 1944) throw new Error("OID arc too long.");
    n = (n << 7n) | BigInt(b & 127);
    if (b < 128) {
      if (!arcs.length) {
        const first = n < 40n ? 0n : n < 80n ? 1n : 2n;
        arcs.push(first);
        n -= 40n * first;
      }
      arcs.push(n);
      n = 0n;
      size = 0;
    }
  }
  if (size) throw new Error("Unterminated OID arc.");
  return arcs.join(".");
}
