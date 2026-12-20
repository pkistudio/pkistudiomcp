import "pkijs";

// PKIjs 3.4.0 forwards generateKey(...args) to SubtleCrypto. Its declarations
// predate the X25519 overload in TypeScript 6's DOM library.
declare module "pkijs" {
  interface AbstractCryptoEngine {
    generateKey(
      algorithm: "X25519" | { name: "X25519" },
      extractable: boolean,
      keyUsages: readonly ("deriveBits" | "deriveKey")[],
    ): Promise<CryptoKeyPair>;
  }
}
