import * as asn1 from "asn1js";
import type { X509ExtensionView } from "@pkistudio/x509gadgets";

export type NetworkResourceKind = "ocsp" | "ca-issuers" | "crl" | "generic";
export type CertificateNetworkResource = { kind: NetworkResourceKind; url: string; label: string };
export type NetworkValidationPlan = {
  kind: NetworkResourceKind;
  operation: "OCSP.query" | "HTTP.fetch";
  url: string;
  reason: string;
};

const AIA = "1.3.6.1.5.5.7.1.1";
const OCSP = "1.3.6.1.5.5.7.48.1";
const CA_ISSUERS = "1.3.6.1.5.5.7.48.2";
const labels = {
  ocsp: "Query OCSP",
  "ca-issuers": "Fetch issuer certificate",
  crl: "Fetch CRL",
  generic: "Fetch network resource",
};

// Read the encoded extension, never a potentially truncated human-readable summary.
export function readExtensionResources(extension: X509ExtensionView) {
  const outer = asn1.fromBER(extension.bytes).result;
  const octets = outer instanceof asn1.Sequence && outer.valueBlock.value.at(-1);
  if (!(octets instanceof asn1.OctetString)) throw new Error("Invalid X.509 extension.");
  const bytes = octets.valueBlock.valueHexView;
  const decoded = asn1.fromBER(bytes);
  const resources: CertificateNetworkResource[] = [];
  const seen = new Set<string>();

  function add(url: string, kind: NetworkResourceKind) {
    if (!/^https?:\/\//i.test(url) || seen.has(kind + "\0" + url)) return;
    seen.add(kind + "\0" + url);
    resources.push({ kind, url, label: labels[kind] });
  }

  if (decoded.offset === bytes.length) {
    if (extension.oid === AIA && decoded.result instanceof asn1.Sequence) {
      for (const description of decoded.result.valueBlock.value) {
        if (!(description instanceof asn1.Sequence)) continue;
        const [method, location] = description.valueBlock.value;
        if (!(method instanceof asn1.ObjectIdentifier)) continue;
        const uri = readUri(location);
        if (!uri) continue;
        const oid = method.valueBlock.toString();
        add(uri, oid === OCSP ? "ocsp" : oid === CA_ISSUERS ? "ca-issuers" : "generic");
      }
    } else {
      // Distribution points, general names and other URI-bearing extensions.
      const pending = [decoded.result];
      while (pending.length) {
        const item = pending.pop()!;
        if (item instanceof asn1.Constructed) {
          for (let i = item.valueBlock.value.length - 1; i >= 0; i--) pending.push(item.valueBlock.value[i]);
        } else {
          const uri = readUri(item) ?? ("value" in item.valueBlock ? item.valueBlock.value : undefined);
          if (typeof uri === "string" && /^https?:\/\//i.test(uri)) add(uri, kindForUri(extension.oid, uri));
        }
      }
    }
  }
  return { resources, bytes };
}

function readUri(node: asn1.AsnType | undefined): string | undefined {
  if (node instanceof asn1.Primitive && node.idBlock.tagClass === 3 && node.idBlock.tagNumber === 6) {
    return new TextDecoder().decode(node.valueBlock.valueHexView);
  }
  return undefined;
}

function kindForUri(oid: string, url: string): NetworkResourceKind {
  if (/ocsp/i.test(url)) return "ocsp";
  if (oid === "2.5.29.31" || oid === "2.5.29.46" || /\.crl(?:$|[?#])/i.test(url)) return "crl";
  if (/issuer|\.cer(?:$|[?#])/i.test(url)) return "ca-issuers";
  return "generic";
}

export function collectNetworkPlans(nodes: { label: string; networkResources?: CertificateNetworkResource[] }[]) {
  const plans = new Map<string, NetworkValidationPlan>();
  for (const node of nodes) {
    for (const { label, url, kind } of node.networkResources ?? []) {
      const operation = kind === "ocsp" || /ocsp/i.test(url) ? "OCSP.query" : "HTTP.fetch";
      const key = operation + "\0" + url;
      if (!plans.has(key)) plans.set(key, { operation, kind, url, reason: node.label + ": " + label });
    }
  }
  return [...plans.values()];
}
