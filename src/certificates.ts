import { X509GadgetsCore } from "@pkistudio/x509gadgets";
import { readCertificateTree, type CertificateTreeNode } from "./certificate-tree.js";
import type { CertificateNetworkResource, NetworkResourceKind, NetworkValidationPlan } from "./certificate-resources.js";

import { decodeInputBytes, encodeOutputBytes } from "./pkistudio.js";
import { safeFetchBytes } from "./safe-fetch.js";

type InputFormat = "auto" | "der" | "ber" | "pem" | "base64" | "headerless-pem" | "hex";
type OutputEncoding = "hex" | "base64";

type CertificateInput = {
  data: string;
  format?: InputFormat;
  sourceName?: string;
};

type ParseCertificateInput = CertificateInput & {
  maxDepth?: number;
  includeDer?: boolean;
  derEncoding?: OutputEncoding;
};

type FetchCertificateNetworkResourcesInput = CertificateInput & {
  resourceKinds?: NetworkResourceKind[];
  urls?: string[];
  timeoutMs?: number;
  maxBytes?: number;
  maxResources?: number;
  encoding?: OutputEncoding;
};

type ByteDescription = {
  length: number;
  encoding: OutputEncoding;
  data?: string;
  preview: string;
};

type SerializedCertificateTreeNode = Omit<CertificateTreeNode, "derBytes" | "networkResources" | "children"> & {
  der?: ByteDescription;
  networkResources?: Array<CertificateNetworkResource & { nodeId: string }>;
  children?: SerializedCertificateTreeNode[];
  childrenTruncated?: number;
};

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 1_048_576;
const DEFAULT_MAX_RESOURCES = 10;

export function parseCertificate(input: ParseCertificateInput) {
  const { decoded, document, resources, plans } = parseCertificateDocument(input);
  const derEncoding = input.derEncoding ?? "hex";

  return {
    certGadgetsVersion: X509GadgetsCore.version, // Retained for existing clients.
    x509GadgetsVersion: X509GadgetsCore.version,
    sourceFormat: decoded.format,
    length: decoded.bytes.length,
    document: {
      id: document.id,
      label: document.label,
      sourceName: document.sourceName,
      size: document.size,
      loadedAt: document.loadedAt.toISOString(),
      root: serializeNode(document.root, {
        maxDepth: input.maxDepth ?? 8,
        includeDer: input.includeDer ?? false,
        derEncoding,
      }),
    },
    networkResources: resources,
    networkPlans: plans,
  };
}

export async function fetchCertificateNetworkResources(input: FetchCertificateNetworkResourcesInput) {
  const { decoded, resources, plans } = parseCertificateDocument(input);
  const encoding = input.encoding ?? "base64";
  const timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = input.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxResources = input.maxResources ?? DEFAULT_MAX_RESOURCES;
  const selectedPlans = plans
    .filter(plan => !input.urls?.length || input.urls.includes(plan.url))
    .filter(plan => !input.resourceKinds?.length || input.resourceKinds.includes(plan.kind))
    .slice(0, maxResources);

  const results = [];
  for (const plan of selectedPlans) {
    results.push(await fetchPlan(plan, { timeoutMs, maxBytes, encoding }));
  }

  return {
    sourceFormat: decoded.format,
    length: decoded.bytes.length,
    resourceCount: resources.length,
    planCount: plans.length,
    selectedCount: selectedPlans.length,
    fetchedCount: results.filter((result) => result.ok).length,
    skippedCount: plans.length - selectedPlans.length + results.filter((result) => result.skipped).length,
    results,
  };
}

function parseCertificateDocument(input: CertificateInput) {
  const decoded = decodeInputBytes(input.data, input.format);
  return { decoded, ...readCertificateTree(decoded.bytes, input.sourceName ?? "certificate") };
}

function bytesToHexPreview(bytes: Uint8Array, limit: number) {
  const hex = Array.from(bytes.subarray(0, limit), b => b.toString(16).padStart(2, "0")).join(" ");
  return bytes.length > limit ? hex + " ..." : hex;
}

function serializeNode(
  node: CertificateTreeNode,
  options: { maxDepth: number; includeDer: boolean; derEncoding: OutputEncoding },
  depth = 0,
): SerializedCertificateTreeNode {
  const { derBytes, networkResources, children, ...rest } = node;
  const serialized: SerializedCertificateTreeNode = { ...rest };

  if (derBytes) {
    serialized.der = options.includeDer
      ? describeBytes(derBytes, options.derEncoding)
      : { length: derBytes.length, encoding: "hex", preview: bytesToHexPreview(derBytes, 48) };
  }

  if (networkResources?.length) {
    serialized.networkResources = networkResources.map((resource) => ({ ...resource, nodeId: node.id }));
  }

  if (children?.length) {
    if (depth < options.maxDepth) {
      serialized.children = children.map((child) => serializeNode(child, options, depth + 1));
    } else {
      serialized.childrenTruncated = children.length;
    }
  }

  return serialized;
}

async function fetchPlan(
  plan: NetworkValidationPlan,
  options: { timeoutMs: number; maxBytes: number; encoding: OutputEncoding },
) {
  const { kind } = plan;
  // The certificate alone does not supply an issuer or an OCSP request body.
  if (plan.operation === "OCSP.query") {
    return {
      ok: false,
      skipped: true,
      kind,
      operation: plan.operation,
      reason: plan.reason,
      url: plan.url,
      error: "OCSP fetching requires request bytes, which were not provided by the certificate plan.",
    };
  }

  try {
    const response = await safeFetchBytes(plan.url, {
      method: "GET",
      timeoutMs: options.timeoutMs,
      maxBytes: options.maxBytes,
    });

    return {
      ok: response.status >= 200 && response.status < 300,
      skipped: false,
      kind,
      operation: plan.operation,
      reason: plan.reason,
      url: plan.url,
      status: response.status,
      statusText: response.statusText,
      finalUrl: response.finalUrl,
      contentType: getResponseHeader(response.headers, "content-type"),
      contentLengthHeader: getResponseHeader(response.headers, "content-length"),
      body: describeBytes(response.bytes, options.encoding),
    };
  } catch (error) {
    return {
      ok: false,
      skipped: false,
      kind,
      operation: plan.operation,
      reason: plan.reason,
      url: plan.url,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

function getResponseHeader(headers: Record<string, string | string[]>, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

function describeBytes(bytes: Uint8Array, encoding: OutputEncoding = "base64"): ByteDescription {
  return {
    length: bytes.length,
    encoding,
    data: encodeOutputBytes(bytes, encoding),
    preview: bytesToHexPreview(bytes, 48),
  };
}
