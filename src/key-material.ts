import { KeyGadgetsCore, type KeyAlgorithmCandidate } from "@pkistudio/keygadgets";
import type { Pkcs12KeyMaterial } from "@pkistudio/keygadgets/pkcs12";

import { decodeInputBytes, encodeOutputBytes } from "./pkistudio.js";

type InputFormat = "auto" | "der" | "ber" | "pem" | "base64" | "headerless-pem" | "hex";
type OutputEncoding = "hex" | "base64";

type MaterialInput = {
  data: string;
  format?: InputFormat;
};

type RecognizeInput = MaterialInput & {
  kind: "private" | "public";
};

type GenerateKeyPairInput = {
  algorithm: string;
  label?: string;
  encoding?: OutputEncoding;
};

type VerifyKeyPairInput = {
  privateKey: string;
  privateKeyFormat?: InputFormat;
  publicKey: string;
  publicKeyFormat?: InputFormat;
};

type CertificateMatchesKeyInput = {
  certificate: string;
  certificateFormat?: InputFormat;
  privateKey?: string;
  privateKeyFormat?: InputFormat;
  publicKey?: string;
  publicKeyFormat?: InputFormat;
  encoding?: OutputEncoding;
};

type CreateCsrInput = {
  privateKey: string;
  privateKeyFormat?: InputFormat;
  publicKey: string;
  publicKeyFormat?: InputFormat;
  subjectDn?: string;
  subjectBytes?: string;
  subjectFormat?: InputFormat;
  hashAlgorithm?: "SHA-256" | "SHA-384" | "SHA-512";
  encoding?: OutputEncoding;
};

type CreateSelfSignedCertificateInput = CreateCsrInput & {
  validityDays?: number;
  keyUsages?: string[];
};

type ReadPkcs12Input = {
  data: string;
  password: string;
  format?: InputFormat;
  sourceName?: string;
  encoding?: OutputEncoding;
};

type WritePkcs12Input = {
  keys: Array<{
    label?: string;
    privateKey: string;
    privateKeyFormat?: InputFormat;
    certificate?: string;
    certificateFormat?: InputFormat;
  }>;
  password: string;
  encoding?: OutputEncoding;
};

export const defaultKeyUsages = KeyGadgetsCore.certificateKeyUsages.filter(usage => usage.defaultChecked).map(usage => usage.id);

function signingSubject(input: Pick<CreateCsrInput, "subjectDn" | "subjectBytes" | "subjectFormat">) {
  if ((input.subjectBytes === undefined) === (input.subjectDn === undefined)) {
    throw new Error("Provide exactly one of subjectDn and subjectBytes.");
  }
  if (input.subjectBytes !== undefined) {
    const { bytes } = decodeInputBytes(input.subjectBytes, input.subjectFormat);
    return { subjectDn: KeyGadgetsCore.subjectDnToString(bytes), subjectBytes: bytes };
  }
  return { subjectDn: input.subjectDn!, subjectBytes: KeyGadgetsCore.createSubjectDn(input.subjectDn!) };
}

export async function listSupportedKeyAlgorithms() {
  const algorithms = await KeyGadgetsCore.getSupportedKeyAlgorithms();
  return {
    algorithms: algorithms.map(describeKeyAlgorithmCandidate),
    candidates: KeyGadgetsCore.keyAlgorithms,
    keyUsages: KeyGadgetsCore.certificateKeyUsages.map(usage => ({ defaultChecked: false, ...usage })),
  };
}

export async function generateKeyPair(input: GenerateKeyPairInput) {
  const material = await KeyGadgetsCore.generateKeyPair(input.algorithm, { label: input.label });
  if (!material.privateKeyDer || !material.publicKeyDer) throw new Error("The runtime did not return a key pair.");

  const encoding = input.encoding ?? "hex";
  const keyInfo = KeyGadgetsCore.recognizeKeyMaterial({
    privateKeyDer: material.privateKeyDer,
    publicKeyDer: material.publicKeyDer,
  });

  return {
    algorithm: describeKeyAlgorithmCandidate(getGenerationOptions(input.algorithm)),
    label: material.label,
    keyInfo,
    privateKey: describeBytes(material.privateKeyDer, encoding),
    publicKey: describeBytes(material.publicKeyDer, encoding),
  };
}

export function recognizeKeyMaterial(input: RecognizeInput) {
  const decoded = decodeInputBytes(input.data, input.format);
  const info = input.kind === "public"
    ? KeyGadgetsCore.recognizeKeyMaterial({ publicKeyDer: decoded.bytes })
    : KeyGadgetsCore.recognizeKeyMaterial({ privateKeyDer: decoded.bytes });

  return {
    kind: input.kind,
    sourceFormat: decoded.format,
    length: decoded.bytes.length,
    ...info,
  };
}

export async function verifyKeyPair(input: VerifyKeyPairInput) {
  const privateKey = decodeInputBytes(input.privateKey, input.privateKeyFormat);
  const publicKey = decodeInputBytes(input.publicKey, input.publicKeyFormat);
  const keyInfo = KeyGadgetsCore.recognizeKeyMaterial({ privateKeyDer: privateKey.bytes, publicKeyDer: publicKey.bytes });
  const matches = await KeyGadgetsCore.verifyPrivateKeyMatchesPublicKey(privateKey.bytes, publicKey.bytes, keyInfo);

  return {
    matches,
    privateKeyFormat: privateKey.format,
    publicKeyFormat: publicKey.format,
    privateKeyLength: privateKey.bytes.length,
    publicKeyLength: publicKey.bytes.length,
    keyInfo,
  };
}

export async function certificateMatchesKey(input: CertificateMatchesKeyInput) {
  if (!input.privateKey && !input.publicKey) {
    throw new Error("privateKey or publicKey is required.");
  }

  const certificate = decodeInputBytes(input.certificate, input.certificateFormat);
  const certificatePublicKeyDer = KeyGadgetsCore.extractCertificatePublicKey(certificate.bytes);
  const certificatePublicKeyInfo = KeyGadgetsCore.recognizeKeyMaterial({ publicKeyDer: certificatePublicKeyDer });
  const publicKey = input.publicKey ? decodeInputBytes(input.publicKey, input.publicKeyFormat) : undefined;
  const privateKey = input.privateKey ? decodeInputBytes(input.privateKey, input.privateKeyFormat) : undefined;
  const keyInfo = KeyGadgetsCore.recognizeKeyMaterial({
    privateKeyDer: privateKey?.bytes,
    publicKeyDer: publicKey?.bytes,
  });
  const matches = publicKey
    ? KeyGadgetsCore.bytesEqual(publicKey.bytes, certificatePublicKeyDer)
    : await KeyGadgetsCore.verifyPrivateKeyMatchesPublicKey(privateKey?.bytes ?? new Uint8Array(), certificatePublicKeyDer, keyInfo);

  return {
    matches,
    certificateFormat: certificate.format,
    certificateLength: certificate.bytes.length,
    publicKeyFormat: publicKey?.format,
    publicKeyLength: publicKey?.bytes.length,
    privateKeyFormat: privateKey?.format,
    privateKeyLength: privateKey?.bytes.length,
    keyInfo,
    certificatePublicKeyInfo,
    certificatePublicKey: describeBytes(certificatePublicKeyDer, input.encoding),
  };
}

export async function createCsr(input: CreateCsrInput) {
  const privateKey = decodeInputBytes(input.privateKey, input.privateKeyFormat);
  const publicKey = decodeInputBytes(input.publicKey, input.publicKeyFormat);
  const hashAlgorithm = input.hashAlgorithm ?? "SHA-256";
  const keyInfo = KeyGadgetsCore.recognizeKeyMaterial({ privateKeyDer: privateKey.bytes, publicKeyDer: publicKey.bytes });
  const result = await KeyGadgetsCore.createCsr({
    privateKeyDer: privateKey.bytes,
    publicKeyDer: publicKey.bytes,
    ...signingSubject(input),
    hashAlgorithm,
  });

  return {
    subjectDn: result.subjectDn,
    hashAlgorithm: result.hashAlgorithm,
    keyInfo,
    length: result.bytes.length,
    encoding: input.encoding ?? "hex",
    data: encodeOutputBytes(result.bytes, input.encoding),
  };
}

export async function createSelfSignedCertificate(input: CreateSelfSignedCertificateInput) {
  const privateKey = decodeInputBytes(input.privateKey, input.privateKeyFormat);
  const publicKey = decodeInputBytes(input.publicKey, input.publicKeyFormat);
  const hashAlgorithm = input.hashAlgorithm ?? "SHA-256";
  const validityDays = input.validityDays ?? 365;
  const keyUsages = input.keyUsages ?? [...defaultKeyUsages];
  const notBefore = new Date();
  const notAfter = new Date(notBefore.getTime() + validityDays * 24 * 60 * 60 * 1000);
  const keyInfo = KeyGadgetsCore.recognizeKeyMaterial({ privateKeyDer: privateKey.bytes, publicKeyDer: publicKey.bytes });
  const result = await KeyGadgetsCore.createSelfSignedCertificate({
    privateKeyDer: privateKey.bytes,
    publicKeyDer: publicKey.bytes,
    ...signingSubject(input),
    hashAlgorithm,
    validityDays,
    keyUsages,
  });

  return {
    subjectDn: result.subjectDn,
    hashAlgorithm: result.hashAlgorithm,
    validityDays: result.validityDays,
    keyUsages,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    keyInfo,
    length: result.bytes.length,
    encoding: input.encoding ?? "hex",
    data: encodeOutputBytes(result.bytes, input.encoding),
  };
}

export async function readPkcs12(input: ReadPkcs12Input) {
  const decoded = decodeInputBytes(input.data, input.format);
  const keys: Pkcs12KeyMaterial[] = await KeyGadgetsCore.readPkcs12(decoded.bytes, input.password, { sourceName: input.sourceName });
  const encoding = input.encoding ?? "hex";

  return {
    sourceFormat: decoded.format,
    keyCount: keys.length,
    keys: keys.map((key) => ({
      id: key.id,
      label: key.label,
      sourceName: key.sourceName,
      keyInfo: KeyGadgetsCore.recognizeKeyMaterial({ privateKeyDer: key.privateKeyDer, publicKeyDer: key.publicKeyDer }),
      privateKey: describeBytes(key.privateKeyDer, encoding),
      publicKey: key.publicKeyDer ? describeBytes(key.publicKeyDer, encoding) : undefined,
      certificate: key.certificateDer ? describeBytes(key.certificateDer, encoding) : undefined,
    })),
  };
}

export async function writePkcs12(input: WritePkcs12Input) {
  const bytes = await KeyGadgetsCore.writePkcs12(
    input.keys.map((key) => ({
      label: key.label,
      privateKeyDer: decodeInputBytes(key.privateKey, key.privateKeyFormat).bytes,
      certificateDer: key.certificate ? decodeInputBytes(key.certificate, key.certificateFormat).bytes : undefined,
    })),
    input.password,
  );

  return {
    keyCount: input.keys.length,
    length: bytes.length,
    encoding: input.encoding ?? "hex",
    data: encodeOutputBytes(bytes, input.encoding),
  };
}

function getGenerationOptions(selection: string): KeyAlgorithmCandidate {
  const supported = KeyGadgetsCore.keyAlgorithms.find((candidate) => candidate.id === selection);
  if (!supported) throw new Error(`Unsupported algorithm: ${selection || "(none selected)"}`);
  return supported;
}

function describeKeyAlgorithmCandidate(candidate: KeyAlgorithmCandidate) {
  return {
    id: candidate.id,
    canonicalId: candidate.canonicalId,
    label: candidate.canonicalLabel,
    algorithm: candidate.algorithm,
    usages: candidate.usages,
  };
}

function describeBytes(bytes: Uint8Array, encoding: OutputEncoding = "hex") {
  return {
    encoding,
    length: bytes.length,
    data: encodeOutputBytes(bytes, encoding),
  };
}
