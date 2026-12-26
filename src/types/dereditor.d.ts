// DerEditor 0.1.x publishes JavaScript without declarations. These are the
// package entry points used by the MCP adapter and X.509 Gadgets' public types.
declare module "@pkistudio/dereditor/core" {
  export type DerEditorInput = string | ArrayBuffer | ArrayBufferView;
  export type InputFormat = "auto" | "der" | "ber" | "pem" | "base64" | "headerless-pem" | "hex";
  export type OidResolver = Record<string, string> | ((oid: string) => string) | { resolve(oid: string): string };

  export interface ParseOptions {
    format?: InputFormat;
    validateRoundTrip?: boolean;
    maxDepth?: number;
    includeRawValue?: boolean;
    includeHexPreview?: boolean;
    hexPreviewLength?: number;
    oidNames?: Record<string, string>;
    useBuiltInOidNames?: boolean;
    oidResolver?: OidResolver;
  }

  interface NodeFields {
    id: string;
    tagClass: 0 | 1 | 2 | 3;
    tagNumber: number;
    constructed: boolean;
    start: number;
    headerLength: number;
    length: number;
    valueStart: number;
    valueEnd: number;
    end: number;
    indefinite: boolean;
    encapsulated: boolean;
  }

  export interface DerEditorParsedNode extends NodeFields {
    offset: number;
    depth: number;
    children: DerEditorParsedNode[];
    valueBytes: Uint8Array;
    dirty: boolean;
    validationError: string;
  }

  export interface DerEditorParsedDocument {
    format: string;
    bytes: Uint8Array;
    encodedBytes: Uint8Array;
    nodes: DerEditorParsedNode[];
  }

  export interface SerializedNode extends NodeFields {
    tagName: string;
    tagClassName: string;
    value: string;
    oidName?: string;
    hexPreview?: string;
    valueHex?: string;
    children?: SerializedNode[];
    childrenTruncated?: number;
  }

  export interface DerEditorCoreApi {
    readonly VERSION: string;
    base64ToBytes(base64: string): Uint8Array;
    bytesToBase64(bytes: Uint8Array): string;
    decodeInput(input: DerEditorInput, options?: Pick<ParseOptions, "format">): { bytes: Uint8Array; format: string };
    decodeOid(bytes: Uint8Array): string;
    describeValue(node: DerEditorParsedNode): string;
    encodeNodes(nodes: DerEditorParsedNode[]): Uint8Array;
    parseElements(bytes: Uint8Array, offset?: number, end?: number, depth?: number): DerEditorParsedNode[];
    flattenNodes(nodes: DerEditorParsedNode[]): DerEditorParsedNode[];
    encodeNode(node: Pick<DerEditorParsedNode, "tagClass" | "tagNumber" | "constructed" | "indefinite" | "encapsulated" | "children" | "valueBytes">): Uint8Array;
    encodeOid(oid: string): Uint8Array;
    parseInput(input: DerEditorInput, options?: ParseOptions): DerEditorParsedDocument;
    parseAsn1(input: DerEditorInput, options?: ParseOptions): { format: string; length: number; nodes: SerializedNode[] };
    serializeNode(node: DerEditorParsedNode, options?: ParseOptions): SerializedNode;
    serializeTree(nodes: DerEditorParsedNode[], options?: ParseOptions): SerializedNode[];
    findNodeById(nodes: DerEditorParsedNode[], nodeId: string): DerEditorParsedNode | null;
    getNodeBytes(nodes: DerEditorParsedNode[], nodeId: string): Uint8Array;
    getNodeValueBytes(node: DerEditorParsedNode): Uint8Array;
    getTagName(node: DerEditorParsedNode): string;
    hexToBytes(text: string, options?: { allowEmpty?: boolean }): Uint8Array;
    resolveOid(oid: string, resolver?: OidResolver): string;
    toLowerHexString(bytes: Uint8Array): string;
  }

  const core: DerEditorCoreApi;
  export default core;
}

declare module "@pkistudio/dereditor/oid-resolver" {
  export interface DerEditorOidResolverInstance {
    readonly names: Readonly<Record<string, string>>;
    resolve(oid: string): string;
    create(names?: Record<string, string>): DerEditorOidResolverInstance;
  }

  const resolver: DerEditorOidResolverInstance;
  export default resolver;
}

declare module "@pkistudio/dereditor/viewer" {
  import type { DerEditorCoreApi, DerEditorInput, OidResolver } from "@pkistudio/dereditor/core";

  export interface DerEditorViewerInstance {
    readonly mount: Element | ShadowRoot;
    readonly root: Element | ShadowRoot;
    close(): void;
    getNodeBytes(nodeId: string): Uint8Array;
    loadBytes(input: DerEditorInput, notice?: string): void;
    setEditable(editable: boolean): void;
  }

  const viewer: {
    readonly core: DerEditorCoreApi;
    readonly version: string;
    init(options?: {
      mount?: string | Element | ShadowRoot;
      shadowRoot?: boolean;
      fullscreen?: boolean;
      editable?: boolean;
      oidResolver?: OidResolver;
      oidNames?: Record<string, string>;
      oidUrl?: string;
      newWindowUrl?: string;
    }): DerEditorViewerInstance;
    autoInit(): DerEditorViewerInstance | null;
  };
  export default viewer;
}
