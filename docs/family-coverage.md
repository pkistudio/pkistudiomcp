# PKI Studio Family 対応表

前回の調査で未搭載だった42件、一部対応だった26件、動作差があった2件の計70件を対象にした。既存28ツールと3プロンプトを維持し、25ツールを追加した。入力例と使用上の制約は [Family tools](family-tools.md) を参照。

`npm test` は stdio と Streamable HTTP で同じIDを検証する。`scripts/family-client.mjs` がIDの重複と欠落を検査し、Radar の R01〜R27 は `scripts/radar-client.mjs`、ローカルCLIは `scripts/radar-cli-test.mjs` で確認する。前回の区分は変更前の状態を示す。

## DerEditor（8件）

| ID | 前回 | 対象機能 | ツール・コマンド | 実装と確認内容 |
| --- | --- | --- | --- | --- |
| E01 | 未搭載 | 既存ノードの識別子を変更 | `edit_asn1` | setIdentifier でクラス・タグ番号・不定長を変更し、不正な内容は拒否 |
| E02 | 未搭載 | プリミティブ値を置換 | `edit_asn1` | setValue で文字列、日時、OID、任意の値HEX、BIT STRING の unusedBits を変更 |
| E03 | 未搭載 | ノードの挿入・子の追加・削除 | `edit_asn1` | insertBefore、appendChild、delete を順に実行。挿入時はノードか単一の elementHex を指定 |
| E04 | 一部対応 | 変更した木から文書を再構築 | `edit_asn1` | nodes に変更済みの木を渡して再構築。複数ルート・入れ子の長さとIDを再計算 |
| E05 | 一部対応 | 入力区間の指定と往復検査の制御 | `parse_asn1`、`normalize_asn1_input` | offset 以上 end 未満を解析。validateRoundTrip=false で不一致も報告 |
| E06 | 一部対応 | 利用者独自のOID辞書 | `list_oid_names`、`resolve_oid`、`parse_asn1` | 起動時の辞書、oidNames による上書き、useBuiltInOidNames による切替 |
| E07 | 一部対応 | 部分木の表示条件と一覧化 | `parse_asn1`、`describe_node` | maxDepth、flat、hexPreviewLength を指定。0でプレビュー省略 |
| E08 | 一部対応 | 選択ノードのツリー形式テキスト出力 | `describe_node`、`parse_asn1` | includeTreeText で選択した木をタグ・長さ・値・ダンプ付きで出力 |

## X.509 Gadgets（10件）

| ID | 前回 | 対象機能 | ツール・コマンド | 実装と確認内容 |
| --- | --- | --- | --- | --- |
| X01 | 未搭載 | CRLの自動識別・意味解析 | `parse_x509_object` | 証明書とCRLを自動判定。kind で明示指定も可能 |
| X02 | 未搭載 | 失効エントリを全件展開 | `parse_x509_object` | revokedCertificates に空リスト、日時、拡張と任意のDERを収録 |
| X03 | 未搭載 | 証明書の失効シリアル照会 | `find_certificate_revocation` | 同じシリアルの掲載有無と発行者の一致を別々に判定 |
| X04 | 未搭載 | 発行者証明書による署名検証 | `verify_x509_signature` | 指定した発行者で証明書とCRLの署名を検証。失敗と未対応を区別 |
| X05 | 未搭載 | 指定時点での有効性・鮮度判定 | `validate_x509_documents` | checkDate で開始前、期限切れ、CRL鮮度、nextUpdate 欠落を確認 |
| X06 | 未搭載 | 複数文書のローカル一括検証 | `validate_x509_documents` | 複数文書の発行者候補、署名、失効状態を文書IDで関連付け |
| X07 | 未搭載 | 比較用のAbstract Textを生成 | `parse_x509_object` | includeAbstractText または abstractOnly で比較用JSONを出力。失効シリアルは残る |
| X08 | 一部対応 | 証明書の構造化属性と日数 | `parse_x509_object` | 発行者・主体のRDNと符号化、validdays を取得 |
| X09 | 一部対応 | 証明書の意味ツリーとフィールド別DER | `parse_x509_object` | includeDer で意味ツリーを展開。Not Before と Not After は別々、Version はTBS全体 |
| X10 | 一部対応 | 証明書・CRLのPEM出力 | `parse_x509_object` | includePem で CERTIFICATE または X509 CRL を出力 |

## Key Gadgets（8件）

| ID | 前回 | 対象機能 | ツール・コマンド | 実装と確認内容 |
| --- | --- | --- | --- | --- |
| K01 | 一部対応 | SubjectDNを単独でDER化 | `encode_subject_dn` | カンマ形式・スラッシュ形式をRDNSequenceに変換 |
| K02 | 未搭載 | SubjectDNのDER解析と文字列化 | `decode_subject_dn` | 末尾データを拒否し、RDN単位の属性・符号化・エスケープ済みDNを出力 |
| K03 | 一部対応 | 既存のSubjectDNのDERを指定して発行 | `create_csr`、`create_self_signed_certificate` | subjectBytes と subjectFormat で既存のRDNSequenceを維持 |
| K05 | 一部対応 | 証明書を使わずSPKI同士を照合 | `compare_public_keys` | 証明書なしで2本のSPKIのバイト列を比較 |
| K06 | 一部対応 | 鍵・証明書の一括した入力判別 | `identify_key_material` | PKCS#8、SPKI、証明書、PFX、公開鍵と秘密鍵の組を識別。秘密鍵本体は非表示 |
| K07 | 一部対応 | 鍵・証明書・CSRのPEM入出力 | `convert_pem` | ラベルを指定したPEM出力と、複数PEMからの抽出・連結 |
| K08 | 一部対応 | 鍵生成候補・KeyUsageの付帯情報 | `list_supported_key_algorithms` | 候補19件と実行環境の対応状況、用途9件のラベル、ビット番号、既定値 |
| K13 | 動作差 | 自己署名証明書のKeyUsage初期値 | `create_self_signed_certificate` | 省略時は keyCertSign と cRLSign のみ。指定した場合は指定どおり |

## DER Builder（7件）

| ID | 前回 | 対象機能 | ツール・コマンド | 実装と確認内容 |
| --- | --- | --- | --- | --- |
| B01 | 未搭載 | Definition Bundleの解析と検証 | `inspect_asn1_bundle` | JSON構文や項目の不備をパス、重大度、コード付きで報告 |
| B02 | 未搭載 | バンドル内の項目選択・見本・表示定義の抽出 | `inspect_asn1_bundle` | IDを優先して型を選び、見本、既定値、表示定義、定義元を取得 |
| B03 | 一部対応 | バンドルを指定した生成と再保存 | `build_asn1_bundle` | 入力を反映してDERとbundleJsonを返す。別エントリと未知メタデータを保持 |
| B04 | 未搭載 | 12種類のNamedObjectの一覧と読出し | `get_asn1_builder_catalog`、`inspect_asn1_bundle`、`build_asn1_bundle` | 12種類を列挙・読出し、付属の71見本を生成 |
| B05 | 未搭載 | 組み込み定義とサンプルの取得 | `get_asn1_builder_catalog` | includeExamples と includePkiDefinition で組み込み定義・スキーマ・入力を取得 |
| B06 | 一部対応 | 型名からの型取得・任意の型の直接符号化 | `encode_asn1_value` | typeName から型を取得。type を直接指定して無名の値も符号化 |
| B07 | 一部対応 | OIDの別名から番号を逆引き | `get_asn1_builder_catalog` | 組み込み別名16件と独自の別名を alias から数値OIDへ変換 |

## ASN.1 Resolver（8件）

| ID | 前回 | 対象機能 | ツール・コマンド | 実装と確認内容 |
| --- | --- | --- | --- | --- |
| S01 | 一部対応 | Resolver固有の定義解析・型一覧 | `inspect_asn1_definitions` | 入力データなしで複数モジュールを解析し、照合対象の型を列挙 |
| S02 | 一部対応 | 組み込みPKI定義と独自定義の併用 | `inspect_asn1_definitions`、`sift_asn1_definition_candidates` | includeBuiltIn で独自定義と PkiComponents を同時に使用 |
| S03 | 一部対応 | プロファイルを任意の定義群へ適用 | `sift_pki_asn1_definition_candidates`、`sift_asn1_definition_candidates` | 独自定義群にも5種類の profiles を適用 |
| S04 | 未搭載 | 解析済みTLVを受け取って再照合 | `sift_asn1_definition_candidates`、`sift_pki_asn1_definition_candidates` | includeNodes の出力を nodes に単体または配列で渡して再照合 |
| S05 | 一部対応 | 指定した型に対する単独照合 | `match_asn1_type` | moduleName、typeName、パスを指定し、0点の場合も不一致理由を取得 |
| S06 | 一部対応 | 選択した候補で再注釈・特徴量を個別取得 | `inspect_asn1_node` | 単一ノードの特徴を抽出。任意の candidate の matchedPaths で再注釈 |
| S07 | 一部対応 | 解析オプションとレポートの上限 | `sift_asn1_definition_candidates`、`sift_pki_asn1_definition_candidates` | 辞書、往復検査、context を指定。以前の候補数・部分木深度・件数上限を解除 |
| S08 | 未搭載 | ローカル定義集のJSON入出力 | `inspect_asn1_definitions` | version 1 の corpora を入出力。名称重複、空の定義、版を検査 |

## ASN.1 Radar（29件）

| ID | 前回 | 対象機能 | ツール・コマンド | 実装と確認内容 |
| --- | --- | --- | --- | --- |
| R01 | 未搭載 | 任意のバイナリから複数のASN.1を発見 | `scan_asn1` | 前後に別データがあるバイナリからTLVを複数検出 |
| R02 | 未搭載 | ログやファイルに混在するHEX・Base64を探索 | `scan_asn1` | ログ・混在データ中のHEX、Base64、PEM本文を走査 |
| R03 | 未搭載 | Fast・Standard・Deepの探索範囲を切替 | `scan_asn1` | level で fast、standard、deep を切替 |
| R04 | 未搭載 | 署名付きPDFからCMSを検出・抽出 | `scan_asn1`、`extract_asn1_finding` | PDF の /Contents から CMS signedData を識別しゼロ埋めを除外 |
| R05 | 未搭載 | 開始タグと信頼度で検出対象を絞る | `scan_asn1` | roots 4種類と minConfidence を適用。非表示のヒットへの関係も除外 |
| R06 | 未搭載 | 入力位置と復号後の位置を対応付ける | `scan_asn1`、`extract_asn1_finding` | 原文と復号後の半開区間を記録し、Base64の3通りの開始位置で抽出 |
| R07 | 未搭載 | 元の符号化を維持して検出範囲を取り出す | `scan_asn1`、`extract_asn1_finding` | includeBytes または finding から元のバイト列を復元。長さ表現も保持 |
| R08 | 未搭載 | 分割入力・欠損を扱う逐次走査 | `scan_asn1` | chunks に分割したバイト列と既知・未知の gap を渡して走査。巨大な座標も保持 |
| R09 | 未搭載 | 途中で切れた構造の部分検出 | `scan_asn1` | partials で完結した子を持つ未完の親、切断理由、判明した想定終端を取得 |
| R10 | 未搭載 | 検出の順次通知と親子関係の後付け | `scan_asn1` | progress とMCP進捗トークンで逐次通知。relation で子と親を後から接続 |
| R11 | 未搭載 | DER・BERの符号化規則違反を判定 | `inspect_asn1_encoding` | DER・BERを別々に検査。長さ、タグ、文字列、数値、OID等の理由コード |
| R12 | 一部対応 | BER分割文字列の論理値を復元 | `inspect_asn1_encoding` | 分割文字列の logicalValue とBIT STRINGの未使用ビットを復元 |
| R13 | 未搭載 | 複数の定義とPKIをコンパイルして照合 | `compile_asn1_schema` | 複数モジュール・IMPORTS・PKIをコンパイル。位置付きエラー、索引、開始識別子、直接照合 |
| R14 | 未搭載 | 実データに対してASN.1制約を検査 | `compile_asn1_schema`、`inspect_asn1_encoding` | 既存TLVに整数範囲、サイズ、構造の制約を適用 |
| R15 | 未搭載 | 定義に依存するDER違反を識別 | `inspect_asn1_encoding` | SET順序、DEFAULT明示、IMPLICITの基底型違反を理由別に判定 |
| R16 | 未搭載 | 制約・OID・項目間の関係を含む型判定 | `scan_asn1`、`inspect_asn1_encoding` | スコア、根拠、パス、不確実性、僅差、信頼度を取得 |
| R17 | 未搭載 | AlgorithmIdentifierの用途とパラメーター検査 | `list_asn1_radar_features`、`inspect_asn1_encoding` | 版と参照先を含むOID規則、用途、パラメーターを照合 |
| R18 | 未搭載 | 公開鍵・署名の符号化形式を検査 | `inspect_asn1_encoding` | SPKI・署名の形式と長さを検査 |
| R19 | 未搭載 | 証明書の項目間の整合性検査 | `inspect_asn1_encoding` | 証明書の版、シリアル、アルゴリズム、時刻の整合性を検査 |
| R20 | 未搭載 | 既存のPKCS#10 CSRを形式検査 | `inspect_asn1_encoding` | PKCS#10の版、Subject、SPKI、属性、署名形式を確認 |
| R21 | 未搭載 | CMS ContentInfoの内容種別とタグを検査 | `inspect_asn1_encoding` | CMSの内容種別OID、明示タグ、内容タグを検査 |
| R22 | 未搭載 | 走査の負荷と探索漏れを把握 | `scan_asn1`、`list_asn1_radar_features` | 8種類の limits、負荷指標、理由別診断、探索範囲の制限を報告 |
| R23 | 未搭載 | 複数標本を分類して未知の定義を推測 | `infer_asn1_definition` | 重複を除いた10件以上の観測から未知の型を推測 |
| R24 | 未搭載 | 推測した定義を別標本・負例で再検査 | `infer_asn1_definition` | 検証用標本、負例、一致数、反例、別解、再読不可・入力変更による留保 |
| R25 | 未搭載 | 定義案と報告を出力し、採用後に再走査 | `infer_asn1_definition`、`scan_asn1` | proposed と reportJson を出力。明示的な rescan または sources で再利用 |
| R26 | 未搭載 | 走査レポートと検出ファイルの一括出力 | `scan_asn1`、`pkistudiomcp-radar` | JSON・NDJSONから抽出データを分離。CLIで標準入力・ファイル、上書き防止と終了コードを確認 |
| R27 | 一部対応 | RadarからResolverで構造比較 | `compare_asn1_resolver` | 単一DERの中立TLV、組み込みと独自定義の比較。Resolverの結果はRadarの点数に加算しない |
| R28 | 動作差 | 複数オクテットにまたがるOIDの復号 | `encode_oid`、`decode_oid_value`、`parse_asn1`、`encode_asn1_value` | 先頭の組も可変長で符号化。2.999.3 と 88 37 03 が双方向に一致 |
| R34 | 一部対応 | 区切り付きHEXと省略形Base64を単独入力 | `parse_asn1`、`normalize_asn1_input`、`scan_asn1` | 区切り・0x付きHEXと末尾パディング省略Base64を明示指定・自動判定で処理 |
