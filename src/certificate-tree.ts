import { createHash } from "node:crypto";
import * as asn1 from "asn1js";
import { parseX509Object, type X509Detail, type X509ExtensionView } from "@pkistudio/x509gadgets";
import {
  collectNetworkPlans,
  readExtensionResources,
  type CertificateNetworkResource,
  type NetworkResourceKind,
} from "./certificate-resources.js";

export type CertificateTreeNode = {
  id: string;
  kind: string;
  label: string;
  note?: string;
  treeValue?: string;
  view: "summary" | "extension" | "network" | "der";
  details: X509Detail[];
  derBytes?: Uint8Array;
  networkUrl?: string;
  networkKind?: NetworkResourceKind;
  networkResources?: CertificateNetworkResource[];
  children?: CertificateTreeNode[];
};

// Keep display labels and plan reasons stable even where the library uses short OID names.
const extensionLabels: Record<string, string> = {
  "2.5.29.14": "Subject Key Identifier",
  "2.5.29.15": "Key Usage",
  "2.5.29.17": "Subject Alternative Name",
  "2.5.29.18": "Issuer Alternative Name",
  "2.5.29.19": "Basic Constraints",
  "2.5.29.31": "CRL Distribution Points",
  "2.5.29.32": "Certificate Policies",
  "2.5.29.35": "Authority Key Identifier",
  "2.5.29.37": "Extended Key Usage",
  "1.3.6.1.5.5.7.1.1": "Authority Information Access",
  "1.3.6.1.4.1.11129.2.4.2": "Signed Certificate Timestamp List",
};

function hexBytes(bytes: Uint8Array, separator = " ") {
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join(separator);
}

// Keep the MCP tree contract (one validity node, per-field DER and extension IDs).
// X.509 Gadgets provides the semantic values. Its display tree splits validity
// into two dates and the version node references the entire TBSCertificate.
export function readCertificateTree(bytes: Uint8Array, sourceName: string) {
  const doc = parseX509Object(bytes, { sourceName, format: "der", kind: "certificate" });
  if (doc.kind !== "certificate") throw new Error("Expected an X.509 certificate.");
  const parsed = asn1.fromBER(doc.bytes);
  if (parsed.offset !== doc.bytes.length || !(parsed.result instanceof asn1.Sequence)) {
    throw new Error("Expected one DER certificate.");
  }
  const [tbs, signatureAlgorithm, signature] = parsed.result.valueBlock.value;
  if (!(tbs instanceof asn1.Sequence) || !(signature instanceof asn1.BitString)) throw new Error("Invalid X.509 certificate.");
  const fields = tbs.valueBlock.value;
  const versionField = fields[0].idBlock.tagClass === 3 && fields[0].idBlock.tagNumber === 0 ? fields[0] : undefined;
  const [serial, algorithm, issuer, validity, subject, publicKey, ...optional] = fields.slice(versionField ? 1 : 0);
  if (!(serial instanceof asn1.Integer) || !(publicKey instanceof asn1.Sequence)) throw new Error("Invalid TBSCertificate.");

  const id = doc.id + ":certificate";
  const children: CertificateTreeNode[] = [];
  const details: X509Detail[] = [{ label: "Source", value: sourceName }];
  function field(kind: string, label: string, value: string, node: asn1.AsnType | undefined, summaryLabel = label) {
    const child: CertificateTreeNode = {
      id: id + ":" + kind, kind, label, note: value, view: "der", derBytes: node?.valueBeforeDecodeView,
      details: [{ label, value }],
    };
    children.push(child);
    details.push({ label: summaryLabel, value });
    return child;
  }

  field("version", "Version", "v" + doc.version + " (" + (doc.version - 1) + ")", versionField);
  const serialHex = hexBytes(serial.valueBlock.valueHexView, ":");
  field("serial-number", "Serial Number", serialHex, serial, "Serial number");
  const tbsAlgorithm = doc.tree.details?.find(d => d.label === "Signature Algorithm (TBS)")?.value;
  field("signature-algorithm", "Signature Algorithm", tbsAlgorithm ?? doc.signatureAlgorithm, algorithm, "Signature algorithm");
  field("issuer", "Issuer", doc.issuer.value, issuer);
  field("validity", "Validity", [doc.notBefore, doc.notAfter].map(d => d.toISOString().replace(".000Z", "Z")).join(" to "), validity);
  field("subject", "Subject", doc.subject.value, subject);
  const spki = field("public-key", "Subject Public Key Info",
    doc.publicKeyAlgorithm.replace(/^ecPublicKey /, "id-ecPublicKey "), publicKey, "Public key");
  const keyBits = publicKey.valueBlock.value[1];
  if (keyBits instanceof asn1.BitString) {
    // RFC 5280 subject key identifier, method 1.
    spki.details.push({ label: "SKI", value: hexBytes(createHash("sha1").update(keyBits.valueBlock.valueHexView).digest()) });
  }
  for (const unique of optional.filter(n => n.idBlock.tagNumber === 1 || n.idBlock.tagNumber === 2)) {
    const isIssuer = unique.idBlock.tagNumber === 1;
    field(isIssuer ? "issuer-unique-id" : "subject-unique-id", isIssuer ? "Issuer Unique ID" : "Subject Unique ID",
      unique.valueBeforeDecodeView.length + " bytes", unique);
  }

  const extensions = doc.extensions.map(ext => extensionNode(id, ext));
  children.push({
    id: id + ":extensions", kind: "extensions", label: "Extensions", view: "summary",
    note: extensions.length + (extensions.length === 1 ? " item" : " items"),
    derBytes: optional.find(n => n.idBlock.tagNumber === 3)?.valueBeforeDecodeView,
    details: extensions.length ? doc.extensions.map(ext => ({ label: extensionLabels[ext.oid] ?? ext.name, value: ext.value }))
      : [{ label: "Extensions", value: "No X.509 v3 extensions were found." }],
    children: extensions,
  });
  field("signature", "Certificate Signature Algorithm", doc.signatureAlgorithm, signatureAlgorithm, "Certificate signature algorithm");
  field("signature-value", "Certificate Signature Value", doc.signatureAlgorithm + " (" +
    signature.valueBlock.valueHexView.length + " bytes)", signature, "Certificate signature");

  const root: CertificateTreeNode = {
    id, kind: "certificate", label: doc.title, note: doc.size + " bytes", view: "summary", derBytes: doc.bytes, details, children,
  };
  return {
    document: { id: doc.id, label: doc.title, sourceName, size: doc.size, loadedAt: doc.loadedAt, root },
    resources: extensions.flatMap(node => (node.networkResources ?? []).map(resource => ({ ...resource, nodeId: node.id }))),
    plans: collectNetworkPlans(extensions),
  };
}

function extensionNode(parent: string, ext: X509ExtensionView): CertificateTreeNode {
  const { resources, bytes } = readExtensionResources(ext);
  const details = [
    { label: "OID", value: ext.oid },
    { label: "Critical", value: String(ext.critical) },
    { label: "Value length", value: bytes.length + " bytes" },
    { label: "Decoded values", value: ext.value },
  ];
  if (resources.length) details.push({ label: "Network resources", value: resources.map(r => r.url).join(", ") });
  return {
    id: parent + ":extension:" + ext.oid.replaceAll(".", "-"),
    kind: "extension", label: extensionLabels[ext.oid] ?? ext.name, view: resources.length ? "network" : "extension",
    note: resources.length > 1 ? resources.length + " network resources" : resources.length ? "network resource" : ext.value,
    treeValue: ext.name === ext.oid ? hexBytes(bytes) : undefined,
    derBytes: ext.bytes, networkUrl: resources[0]?.url, networkKind: resources[0]?.kind,
    networkResources: resources.length ? resources : undefined, details, children: [],
  };
}
