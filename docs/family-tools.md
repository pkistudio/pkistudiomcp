# PKI Studio Family ツールの使い方

この版では、既存28ツールに25ツールを加えた。stdio と Streamable HTTP で同じ53ツール、3プロンプトを利用できる。全項目の対応は [監査ID別の一覧](family-coverage.md) を参照。Node.js 24以降が必要。

MCPの応答は `content[0].text` に入るJSON。例は `tools/call` の `name` と `arguments` を示す。引数のスキーマは `tools/list` で確認できる。データは呼び出しごとに渡す。秘密鍵、PFX、抽出したバイト列を会話やログに残さないよう、機密性の高い入力はローカルで扱う。

## ASN.1 の読取りと編集

```json
{"name":"parse_asn1","arguments":{"data":"ff30050603883703ff","format":"hex","offset":1,"end":8,"includeRawValue":true,"includeTreeText":true,"oidNames":{"2.999.3":"local-test"}}}
```

- 範囲は復号したバイト列の先頭を0とする半開区間。返されるノード位置も元のバイト列を基準とする。既定で再符号化時に差が出る入力を拒否する。`validateRoundTrip=false` なら `normalize_asn1_input` で元の長さと再符号化後の長さ、`roundTrip` を比較できる。非最短長などを保存したい場合はRadarの抽出を使う。
- `flat=true` で深さ優先の一覧、`maxDepth` で表示深度、`hexPreviewLength` でプレビューのバイト数を指定できる。`describe_node` では `nodeId` を指定し、一覧は `flatNodes` で取得する。
- OIDは `list_oid_names` で一覧取得し、`prefix` で絞り込める。`oidNames` は数値OIDをキーとする辞書。`useBuiltInOidNames=false` ではリクエスト内の辞書だけを使う。管理者は起動時に `PKISTUDIOMCP_OID_NAMES_PATH` で同形式のローカルJSONを指定できる。辞書はサーバーの全利用者が参照できる。パスやURLをMCPから読み込む機能はない。
- `encode_oid` と `decode_oid_value` はタグと長さを含まない値オクテットを扱う。`2.999.3` の値は `883703`、TLVは `0603883703`。

```json
{"name":"edit_asn1","arguments":{"data":"300302012a","format":"hex","operations":[{"op":"setValue","nodeId":"2","valueHex":"07"},{"op":"appendChild","nodeId":"1","node":{"tagNumber":6,"text":"2.999.3"}},{"op":"setIdentifier","nodeId":"1","indefinite":true}]}}
```

この例の出力は `308002010706038837030000`。各操作の直後に再解析してIDを深さ優先で振り直す。挿入・削除の後は新しいIDを使う。

| 操作 | 入力 |
| --- | --- |
| `setIdentifier` | `tagClass` は0から順に Universal、Application、Context-specific、Private。`tagNumber` と構築型の `indefinite` を指定可能。基本型／構築型の別を維持する |
| `setValue` | `text` か `valueHex` の一方。OID、UTF8、Numeric、Printable、Teletex、IA5、UTC・Generalized Time、BMPに文字列入力が可能。BIT STRING に `unusedBits` を指定した場合、`valueHex` はその先頭オクテットを含まない |
| `insertBefore` / `appendChild` | `node` か単一TLVの `elementHex` の一方。子を追加できるのは構築型 |
| `delete` | 選択ノードとその配下を削除 |

`data` の代わりに `nodes` を渡すと複数ルートを再構築できる。`parse_asn1` で `includeRawValue=true`、深度制限なし、ネスト形式で取得した木を使う。子の値は `valueHex` を修正する。表示用 `value` は再構築には使わない。編集後に元の署名が有効とは限らない。

## 証明書とCRL

1. `parse_x509_object` に `data` と `format` を渡す。`kind` は `auto`、`certificate`、`crl`。文書ごとに1つの証明書またはCRLを渡す。`includeDer` と `derEncoding` で意味ツリー、拡張、失効エントリのバイト列を取得できる。`includePem` は元のバイト列に適切なラベルを付ける。旧 `parse_certificate` の出力とネットワーク取得計画はそのまま利用できる。
2. `includeAbstractText=true` で比較用JSONを付ける。`abstractOnly=true` なら文書種別と比較用文字列だけを返す。失効シリアルは残るため匿名化には使えない。
3. `verify_x509_signature` は `document` と `issuerCertificate`、`find_certificate_revocation` は `certificate` と `crl` を受け取る。各値は `{data, format, sourceName?}`。失効照会の `listed` はシリアル掲載、`issuerMatches` は発行者一致を表す。署名検証の結果は `result.status` を確認する。
4. `validate_x509_documents` では `documents` に文書の配列、`checkDate` にタイムゾーン付きISO 8601（省略時は現在時刻）を指定する。`results` の `documentId` と `relatedDocumentId` を文書一覧と照合できる。対象は入力した文書間の署名、時点、失効などの確認に限られる。完全な認証パスや信頼性は確立しない。自動取得は行わない。

## 鍵とSubject DN

```json
{"name":"encode_subject_dn","arguments":{"subjectDn":"/C=JP/O=Example/CN=Test","encoding":"hex"}}
```

- `decode_subject_dn` にRDNSequenceを渡すと属性、文字列型、エスケープ済みのDNを取得できる。`create_csr` と `create_self_signed_certificate` には文字列 `subjectDn` または返された `data` を `subjectBytes` として渡し、後者は `subjectFormat` で形式を指定する。
- `keyUsages` の省略時は `keyCertSign` と `cRLSign`。以前と同じ3用途が必要なら `["digitalSignature","keyCertSign","cRLSign"]` と明示する。`list_supported_key_algorithms` の `candidates` は全候補、`algorithms` は実行環境で使えるもの、`keyUsages` は用途ごとのビット番号・表示名・既定値。
- `identify_key_material` で秘密鍵・公開鍵・証明書・PFXを判別する。`pairedKey` はもう一方の鍵。鍵の組の実際の一致は `verify_key_pair`、SPKI同士のバイト一致は `compare_public_keys` の `left` と `right` で確認する。PFXは `sourceName` に .p12 または .pfx を指定でき、`password` を渡すと内容の概略を返す。
- `convert_pem` の `to="pem"` では `label` を指定し、`to="der"` では任意の `label` に一致するブロックをすべて連結する。秘密鍵の変換結果には秘密鍵が含まれる。

## DER Builder

```json
{"name":"get_asn1_builder_catalog","arguments":{"includeExamples":true,"includePkiDefinition":true,"alias":"commonName"}}
```

```json
{"name":"build_asn1_bundle","arguments":{"namedObject":"person","entry":"Person","input":{"name":"Alice","age":42}}}
```

`inspect_asn1_bundle` と `build_asn1_bundle` は `namedObject` か `bundle`（JSONオブジェクトまたは文字列）を受け取る。`entry` はID、次に型名で検索する。省略するとバンドルIDに一致する項目、なければ先頭を選ぶ。生成値は `input`、`sampleInput`、`defaultInput` の順で選ぶ。`built` と診断を確認し、再保存には `bundleJson` を使用する。

付属の `certification-request` と `certificate-list` では計6件の見本に対応する型が定義原文から抜けている。該当する付属原文を使って欠落型を選択した場合だけ、組み込みPKI部品から必要な型を追加してSchema Modelとして返す。追加した型は `supplementalTypes` で確認できる。

`encode_asn1_value` は `definition` または `schema` と `typeName` を与えると型を取得できる。`input` を付けると符号化する。型を `type` として直接渡すこともできる。Builderでの `oidNames` は別名から数値への辞書。

```json
{"name":"encode_asn1_value","arguments":{"type":{"kind":"objectIdentifier"},"input":"2.999.3"}}
```

## ASN.1 Resolver

```json
{"name":"sift_asn1_definition_candidates","arguments":{"data":"300506032b6570","format":"hex","definition":"Local DEFINITIONS ::= BEGIN Id ::= SEQUENCE { value OBJECT IDENTIFIER } END","includeBuiltIn":true,"includeNodes":true}}
```

- `inspect_asn1_definitions` で定義だけを解析する。`definition`、`definitions`、`corpora` を使用可能。既定は組み込みPKIで、独自定義がある場合は `includeBuiltIn=true` で併用する。`corporaJson` は `version: 1` と `corpora` 配列を含み、各要素の `name`、`sourceName`、`sourceText`、`builtin` を保存する。
- 両方の `sift_*` で任意の定義群と `profiles` を組み合わせられる。`roots[i].node` を次の `nodes` に渡すと再解析を省ける。`maxResults`、`maxSubtreeDepth`、`maxSubtreeReports` は必要に応じて小さく指定する。`context` はResolverの予約引数。中立ノードの読込み深度は256まで。
- `match_asn1_type` は `typeName` を指定し、必要なら `moduleName`、`nodeId`、`schemaPath`、`nodePath` を加える。`possible=false` の場合も根拠を確認できる。`inspect_asn1_node` は特徴量と、任意で `candidate` に渡した既存候補の注釈を返す。

## ASN.1 Radar

```json
{"name":"scan_asn1","arguments":{"data":"log=\"0x3003020101\"; body=\"MAMCAQE\"","format":"utf8","level":"standard","includeBytes":true,"encoding":"hex"}}
```

```json
{"name":"scan_asn1","arguments":{"chunks":[{"kind":"bytes","data":"3006020101","format":"hex"},{"kind":"gap","missingBytes":"3"},{"kind":"bytes","data":"3003020109","format":"hex"}],"partials":true,"reportFormat":"ndjson"}}
```

- `format="utf8"` はログやPEM本文を含む原文をそのまま走査する。バイナリやPDFはファイル全体を `base64` または `hex` で渡す。`format="pem"` はPEMを復号した後の位置を基準にする。`auto` はPEM、HEX、Base64の順に判定する。各チャンクは個別に復号できる単位で渡す。
- `level` は生バイトの `fast`、文字列の先頭も調べる `standard`（既定）、復号したフィールド内部まで調べる `deep`。`mode` は `der`（既定）または `ber`。`roots` は `sequence`、`containers`（既定）、`schema`、`all`。`minConfidence` は `low`、`medium`、`high` を指定できる。信頼度による絞り込みを有効にすると、候補なしのヒットも除外される。
- `events` の `hit` は `finding` を持つ。親が後で確定した場合は `relation` の `parentId`、`childId`、`path` で結び付く。MCPの進捗トークンと `progress=true` の両方を指定すると `notifications/progress` の `message` に各イベントのJSONが順に届く。クライアントが通知を扱えない場合も最終結果を取得できる。
- `segment` ごとの位置は0始まりのバイト単位で終端を含まない。大きな位置とカウンターは十進文字列で返す。`missingBytes` がある場合は位置が進み、ない場合は新しいセグメントになる。`decoded` はフィールドの原文位置と復号後の位置を保持する。
- `includeBytes=true` では `files` に完全な候補、`fragments` に未完の断片を返す。`extract_asn1_finding` には同じ入力と完全な `finding` を渡す。原文範囲から復元した要素の種別と長さを確認する。元入力の同一性は呼び出し側で維持する。元データのハッシュ照合は行わない。
- 既定の1ページは最大1,000イベント。`maxEvents` は1〜10,000。おおむね8 MiBで次ページに移り、単一イベントは分割しない。`page.nextEventOffset` があれば同じ引数の `eventOffset` に渡す。ページごとに再走査するため集計と通知は全体分。`reportFormat="ndjson"` で `events` に代えて `ndjson` に集計行まで格納する。抽出データはどちらのイベント列にも含めない。
- `list_asn1_radar_features` で既定の `limits` 8種類とOID規則を確認できる。`summary.coverage="limited"` の場合は診断コードと `metrics` を確認する。範囲外として除外されたヘッダーは `filteredHeaders` で区別できる。

### 直接検査・推測・再走査

```json
{"name":"inspect_asn1_encoding","arguments":{"data":"24800401410401420000","format":"hex"}}
```

```json
{"name":"compile_asn1_schema","arguments":{"profile":"none","sources":[{"name":"sample.asn1","text":"Sample DEFINITIONS ::= BEGIN Code ::= INTEGER (0..255) END"}],"firstOctet":2,"element":{"format":"hex","data":"020107"}}}
```

- `inspect_asn1_encoding` は1つのTLVに対して `derCheck` と `berCheck` で構文・値を検査し、`der` と `reasons` で型定義に依存する判定を含めて報告する。BER分割文字列の結合値は `logicalValue`。BIT STRINGの場合は未使用ビット数を含み、データのみは `bitPayload`。型の証拠は `candidates[].evidence`。証明書・CSR・CMSの形式検査は署名や信頼性の検証を行わない。
- `sources` にはモジュールを `{name,text}` の配列で渡す。`profile` は既定で `pki`、無効化は `none`。`compile_asn1_schema` で `useIndex`、`firstOctet`、`identifier`、`element` を指定できる。`compare_asn1_resolver` は単一DERに対するResolver判定を別に返す。`resolverDefinitions` はResolver用の原文配列、`resolverPki` は同エンジン用の組み込み定義の有無。
- `infer_asn1_definition` は `inputs` に1つ以上のバイナリまたはチャンク列、`negatives` に任意の負例を受け取る。推測時だけ `profile` の既定は `none`。既知の型を除外する場合は定義群を指定する。各群で異なる標本が10件以上必要。各入力の `live=true` は再読なし、`recheck` は別の読取り時点のデータ。`proposals` の検証用件数、負例の誤一致、留保を確認する。
- `proposed` は `proposed.asn1` 用、`reportJson` は報告用。確認後に `proposed` を `scan_asn1` の `sources` に追加できる。`rescan` に入力を指定した場合だけ同じ呼び出し中に再走査し、以後のリクエストに定義を残さない。

### ローカルCLI

```sh
pkistudiomcp-radar scan signed.pdf --profile pki --extract-dir found > scan.ndjson
pkistudiomcp-radar scan - --mode ber --partials < input.ber
pkistudiomcp-radar infer examples.bin --out proposed.asn1 --report report.json
pkistudiomcp-radar scan examples.bin --schema proposed.asn1 --roots schema
```

ソースから実行する場合は `npm ci` の後、コマンド名を `node dist/radar-cli.js` に置き換える。CLIでPKIを使用する場合は `--profile pki` を明示する。`--extract-dir` は完全な候補だけを保存し、既存ファイルを上書きしない。終了コードは0が完了、1が入出力または内部エラー、2が設定エラー、3が探索範囲の制限。MCPはサーバー上の任意のパスを読み書きしない。
