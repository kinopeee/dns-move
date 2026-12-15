# DNS Move 0.1.0

SiteGround / お名前.com → Amazon Route 53 の移行を、**入力整理・変更計画・移行先準備・レコード反映・権威DNS比較**まで進めるPython CLIです。

初版は個人利用のための実装です。移行元の管理画面を自動操作する機能、ドメイン登録先の移管、登録先でのネームサーバー変更、DNSSEC設定変更、旧DNSの削除は含みません。SiteGroundの公式資料で公開DNS取得API／正式なゾーンエクスポート手順を確認できなかったため、取得済みBINDゾーンファイル、または管理画面から転記したCSVを入力にします。お名前.comは、お名前.com Naviのゾーンエクスポートで得たテキストファイルを入力にできます。

## 最短で試す（AWS接続不要）

Python 3.11以上で、展開したフォルダ内から実行します。

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
dns-move --help
dns-move inspect --domain example.com --input examples/example.zone --out output/inspection.json
dns-move plan --domain example.com --input examples/example.zone --out output/plan.json --html output/plan.html
```

`inspect` と `plan` はローカル処理です。AWS認証情報も外部ネットワークも使いません。既存の出力ファイルは上書きしないので、再実行時は新しいファイル名を指定してください。

## 除外ファイルを使う例

`examples/migration-case/` に、実際の移行に近い構成の**架空のゾーン（24値・21レコードセット）**を含めています。

```bash
dns-move inspect --domain example.com --input examples/migration-case/source.zone --out output/case-inspection.json
dns-move plan --domain example.com --input examples/migration-case/source.zone --exclude-file examples/migration-case/exclude-retired.txt --out output/case-plan.json --html output/case-plan.html
```

廃止済みという想定の4つのCNAMEを `--exclude-file` で明示的に外し、ルートNSを移行対象から除くと、18値・16セットの計画になります。除外ファイルを指定しなければ、その4件も入力に残ります。

実際のゾーンデータや、そこから作った計画・検証結果には、サーバーのIPアドレスなどが含まれます。このリポジトリでは `cases/`、`output/`、ルートの `source.csv` を `.gitignore` に入れています。別の場所に保存する場合は、誤ってコミットしないよう注意してください。

## SiteGroundから入力を準備する

現在の公式案内では `Client Area → Services → Domains → Settings → DNS Zone Editor`、または対象サイトの `Site Tools → Domain → DNS Zone Editor` を使います。

1. 全ページの名前・型・TTL・値を確認する。メール認証、所有確認、委任レコードも含める。
2. ゾーンファイルを取得できるならBIND形式で保存する。取得方法は利用環境またはSiteGroundサポートで確認する。
3. ファイルがなければ、下記のCSVへ転記する。初版には画面全体を自動取得したり、スクリーンショットから確定データを作ったりする機能はない。
4. 全件を確認できたことは利用者が判断する。公開DNS照会から未知の名前を網羅したとは判断しない。

```bash
dns-move init-siteground --domain example.com --out source.csv
```

CSVヘッダーは `name,type,ttl,value` 固定です。1行1値。同名・同型の複数行は同じTTLに揃えます。これは本ツールの入力形式で、SiteGround公式CSV出力形式を意味しません。

```csv
name,type,ttl,value
@,A,3600,192.0.2.10
www,CNAME,3600,example.com.
@,MX,3600,10 mail.example.com.
@,TXT,3600,"""v=spf1 -all"""
```

`value` はBINDのRDATA表記です。MXは `優先度 ホスト名`、SRVは `優先度 重み ポート ホスト名`。TXTはDNSの引用符を保ったうえでCSVの引用符をエスケープします。CSVを扱える表計算ソフトで保存するか、同梱 `examples/siteground.csv` を参考にしてください。名前や参照先に末尾ドットがない場合はゾーン名を付加します。ただし `www.example.com` のように、末尾ドットがなく既にゾーン名で終わる名前は、二重付加（`www.example.com.example.com.`）を防ぐためエラーにします。

## お名前.comから入力を準備する

対象は、お名前.comの「DNSレコード設定」（ネームサーバーが `01.dnsv.jp`〜`04.dnsv.jp`）を使っているドメインです。お名前.comで登録していても、ネームサーバーが別のもの（レンタルサーバーの `ns-rs1.gmoserver.jp` 等や他社DNS）なら、実際に使われているレコードはその提供元で確認してください。ファイルを取得できない場合は、上記と同じ形式のCSVへ転記します（`init-siteground` が作るひな形は移行元に依存しません）。

1. お名前.com NaviのDNSレコード設定画面で、入力項目右上の「エクスポート」からテキストファイルを保存する。
2. 管理画面の「登録済レコード」と件数・値を照合する。「状態」が無効のレコードがファイルに含まれるかは公式資料で確認できていない。移行しないものは `--exclude` で名前ごと外すか、入力ファイルのコピーから該当行を削除する。
3. ローカルで検査する。

```bash
dns-move inspect --domain example.com --input examples/onamae.zone --out output/onamae-inspection.json
dns-move plan --domain example.com --input examples/onamae.zone --out output/onamae-plan.json --html output/onamae-plan.html
```

`examples/onamae.zone` は、公式ヘルプが示す**インポート用の記載例**の構成に、架空のレコードを加えたものです。**実際のエクスポートファイルでの動作は未検証です。** 出力形式の詳細は公開されていないため、次の場合は推測で補正せず、エラーで停止します。

| エラーになる入力 | 対応 |
| --- | --- |
| 名前や参照先（CNAME・MX・NS・SRV）に末尾ドットがない | 管理画面の値と照合し、完全な名前＋末尾ドットに直す |
| TXTの値が `"` で囲まれていない | 値全体を `"` で囲む |
| TXTの1文字列が255バイトを超える（お名前.comは510文字まで入力可能） | 同じ行で `"前半" "後半"` に分ける |
| UTF-8以外の文字コード | 元の文字コードを確認し、`iconv` 等でUTF-8に変換する |

末尾ドットを必須とする検査は、SOAが `01.dnsv.jp` 等ならば自動で有効になります。SOAがないファイルでは `--format onamae` を指定してください。`--format bind` を指定すると、通常のBINDの相対名として読みます。

計画ができたら、現在のお名前.comの権威DNSと照合します。無効レコードの混入や値の読み違いは、ここで不一致として見つけられます。

```bash
dns-move verify --plan output/onamae-plan.json --server 01.dnsv.jp --server 02.dnsv.jp --server 03.dnsv.jp --server 04.dnsv.jp --out output/source-check.json --html output/source-check.html
```

URL転送などDNSレコード以外の機能は移行しません。DNSSECを利用中の場合は、ネームサーバー変更前に親側DSの扱いを別途確認してください。

## Route 53に準備して反映する

AWSの通常の認証チェーンまたは既存プロファイルを使います。CLI引数や計画JSONへアクセスキーを書く仕組みはありません。AWS SSO等は、普段使うAWS CLIで認証しておきます。

### コマンドごとの変更有無と必要なIAM権限

`--dry-run` オプションはありません。代わりに段階ごとにコマンドが分かれていて、Route 53のレコードを書き換えるのは `apply` だけです。

| コマンド | 通信先 | 変更 | 必要なIAMアクション |
| --- | --- | --- | --- |
| `init-siteground` / `inspect` / `plan` | なし | なし | 不要 |
| `verify` | DNSサーバー | なし（照会のみ） | 不要 |
| `prepare --zone-id` | AWS | なし（移行先を読み取り、計画と比較） | `route53:GetHostedZone`、`route53:ListResourceRecordSets` |
| `prepare --create-zone` | AWS | **ホストゾーンを作成（有料）** | 上記に加えて `route53:CreateHostedZone`、`route53:ListHostedZonesByName` |
| `apply` | AWS | **レコードを作成・更新** | `route53:GetHostedZone`、`route53:ListResourceRecordSets`、`route53:ChangeResourceRecordSets` |
| `status` | AWS | なし | `route53:GetChange` |

`apply` は確認プロンプトを出さずに書き込みます。事前に `prepare --zone-id` の結果を確認してください。

最小権限のポリシー例、認証、ネームサーバー切替の要点、エラー時の対応は [docs/AWS.md](docs/AWS.md) にまとめています。

### 1. 全件確認後の計画

```bash
dns-move plan --domain example.com --input source.csv --inventory-confirmed --out output/confirmed-plan.json --html output/confirmed-plan.html
```

`--inventory-confirmed` は、利用者が現時点の完全な入力一覧と照合したという申告です。本ツールが網羅性を証明するものではありません。確認用の `plan` や `verify` は申告なしでも使えます。レコードを反映する `apply` は申告のない計画を受け付けません。

### 2. 移行先を選ぶ

既に作成したパブリックホストゾーンを指定する場合：

```bash
dns-move prepare --plan output/confirmed-plan.json --zone-id Z_REPLACE_WITH_ACTUAL_ID --profile my-aws-profile --out output/prepared.json --html output/prepared.html
```

新規作成する場合（ホストゾーンのAWS利用料金が発生）：

```bash
dns-move prepare --plan output/confirmed-plan.json --create-zone --profile my-aws-profile --out output/prepared.json --html output/prepared.html
```

上記はどちらか一方を実行します。同名の公開ゾーンが既にある場合、`--create-zone` は停止します。ゾーン名・公開/非公開・割り当てられたNSを検証し、明示的なゾーンIDで再実行してください。新規作成に成功した後で処理が中断した場合、出力JSONのゾーンID／CallerReferenceを確認し、既存ゾーンとして再開します。

`prepare` はレコード変更を送信しません。移行先に同名・同型の異なるレコードがあれば、通常は競合として停止対象になります。既存値の更新を意図する場合に限り、最初の `plan` に `--allow-update` を付けて再作成し、UPSERTの内容と保存された `target_before` を確認します。Aliasや加重・フェイルオーバー等の高度なルーティング設定は初版で更新しません。

### 3. 計画のレコードを反映する

```bash
dns-move apply --plan output/prepared.json --confirm-domain example.com --profile my-aws-profile --out output/receipt.json
dns-move status --receipt output/receipt.json --profile my-aws-profile --out output/status-1.json
```

一つのChangeBatchを送信します。準備後に移行先の状態が変わっていれば停止します。AWSには条件付きUPSERTがないため、準備から反映の間は同じゾーンを別の担当者・ツールで編集しないでください。単一バッチの上限を超える変更は停止し、勝手に分割しません。

API送信前に操作記録を保存します。通信切断で応答が失われた場合は成功/失敗を断定せず、操作記録とAWSの状態を照合してから進めます。自動で書込みを再送しません。

`INSYNC` はRoute 53の権威DNSへの反映状態です。登録先の委任変更、世界中のキャッシュ更新、Webやメールの正常動作の完了を表すものではありません。

## 切替前・切替後のDNS検証

旧DNSの指定した権威サーバーと、計画の移行対象を照合：

```bash
dns-move verify --plan output/confirmed-plan.json --server ns1.siteground.net --server ns2.siteground.net --out output/source-check.json --html output/source-check.html
```

Route 53の割当済み権威サーバーすべてに照会：

```bash
dns-move verify --plan output/prepared.json --target --out output/target-check.json --html output/target-check.html
```

名前と型を指定して直接照会し、回答値を比較します。CNAMEの応答を別型の一致として数えません。

子委任のNSは、指定したサーバーが返す委任応答（AAフラグなし）と比較します。比較前に同じIPへ計画の対象ドメイン（親ゾーン）のSOAを照会し、権威応答を確認します。確認できない場合、委任応答にRAフラグがある場合、または非権威応答のAuthorityセクションにSOAが含まれる場合は検証不能です。委任先のネームサーバーには照会しません。子委任の配下にあるglueのA/AAAAは、応答が委任に置き換わるため検証不能になります。

TXTの大小文字は保ち、同じ文字列を複数の断片へ分けた違いは照合時に吸収します。TTL差は通常は注意表示、`--strict-ttl` なら不一致です。

| 終了コード | 意味 |
| --- | --- |
| 0 | 入力検査・計画・操作成功、または指定範囲のDNS照合PASS |
| 1 | 引数・入力・ファイル・AWS操作等のエラー |
| 2 | DNS値の不一致、または計画の競合 |
| 3 | DNS照会の検証不能（timeout、REFUSED、SERVFAIL、AAなし等） |
| 130 | 中断 |

不一致と検証不能が両方ある場合はFAIL／2で、詳細に検証不能も残します。PASSは**入力されたレコードと指定した権威DNSについて**の判定です。削除・除外した名前の不存在、未知の名前、委任先の全子ゾーン、DNSSEC暗号検証、アプリやメールの業務試験は含みません。

## ネームサーバー切替の扱い

初版は登録事業者のNSを変更しません。SiteGroundがDNSホスティング、別の会社がドメイン登録先という構成もあるため、登録先を別途確認します。Route 53のNSは `prepared.json` の `target.name_servers` にあります。

切替前に、完全な元一覧との一致、依存するSiteGroundサービスの契約継続、親側DS/DNSSEC、旧TTLがキャッシュされる期間を確認してください。通常のAレコードのTTLだけで委任のキャッシュ期間は判断できません。新旧を並行維持し、切替後もDNSと実際のサービスを確認します。元のネームサーバーへ戻しても即時に全利用者へ戻る保証はありません。

## 対応範囲

- A / AAAA / CNAME / MX / TXT / SRV / CAA / NS / 子委任のDS。
- ルートNSとSOAはRoute 53が生成したものを保持。
- ソースのDNSSEC署名用レコードはコピーせず、警告を表示。ゾーン直下のDSは拒否。
- 初版はHTTPS/SVCBなど未対応の型をエラーにし、無視して進めない。
- TXTはBIND・CSVとも引用符を必須とする。引用符のない値は、空白での分割や `;` 以降の欠落が起きるためエラーにする。
- `$INCLUDE`、`$GENERATE`を許可しない。外部ファイルを参照しない。
- 重複、同一セットのTTL差、CNAME競合、ゾーン外のレコードを拒否。
- 子ゾーンへ委任する設定は、glue等を除き配下の権威レコードを無条件に移さない。
- DNS名はASCII／Punycode（`xn--...`）で入力する。Unicodeのドメイン名は自動変換せず拒否する。TXTのUnicode文字列はUTF-8のバイト列として扱う。
- BINDとRoute 53で異なる数値エスケープは、TXT値とRoute 53から返された名前について変換する。TXT以外の値に数値バイトエスケープがある特殊なCAA等は、初版ではエラーにする。
- 移行先の子NSを変更する際、入力に含まれない既存の子DSが残る場合は停止する。DSを明示的に入力へ含めて確認するか、その委任を別途管理する。
- Alias、加重、レイテンシ、地理、フェイルオーバー、ヘルスチェック等の移行先機能は初版の自動更新対象外。
- 任意ゾーンを自動発見する機能や、ゼロダウンタイムの保証は含まない。

## 開発とテスト

```bash
python -m pip install -e '.[dev]'
python -m pytest -q
python -m build
```

テストはBIND/CSVの異常入力、レコードの正規化、AWS競合・対象検証・バッチ制限、DNSの不一致/timeout/非権威応答などを扱います。AWSアカウントへ書き込む試験は含みません。実機検証前に使い捨ての所有ドメイン・ホストゾーンで確認してください。

BIND読込はdnspythonが入力を黙って統合・省略しないよう、パーサーのフックを使っています。このため、検証した `dnspython==2.9.2` に固定しています。依存更新時はテストを実行してから固定バージョンを変更します。

配布時の検証範囲と結果は `docs/VALIDATION.md` を参照してください。

## 一次資料

- SiteGround DNS管理: https://www.siteground.com/kb/manage-dns-records
- SiteGround Site Tools: https://www.siteground.com/kb/manage-dns-records-site-tools
- お名前.com ゾーンのインポート/エクスポート: https://help.onamae.com/answer/14993
- お名前.com ゾーンのテンプレート（エクスポートの操作）: https://www.onamae.com/guide/p/75
- お名前.com DNSレコード設定の入力可能文字: https://help.onamae.com/answer/7894
- お名前.com 各レコードの意味: https://help.onamae.com/answer/7883
- お名前.com ネームサーバー別の設定方法: https://help.onamae.com/answer/14353
- AWS DNS移行: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/migrate-dns-domain-in-use.html
- AWS Route 53のIAMアクション: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonroute53.html
- AWS ChangeResourceRecordSets: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
- AWS制限: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html
- AWSドメイン名表記: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DomainNameFormat.html
- AWS TXTレコード表記: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html#TXTFormat
- dnspythonゾーン読込: https://dnspython.readthedocs.io/en/latest/zone-make.html

## ライセンス

[MIT License](LICENSE)
