# DNS Move 0.1.0 追加検証・修正報告

> 公開にあたり、実ドメイン名とそれを含むファイル名を伏せています。検証に使った実ドメインのデータ、`validation-output/` の成果物、`cases/` はこのリポジトリに含まれません。

検証日: 2026-12-15（JST）  
実施者: Devin  
対象: 提出された `dns-move-0.1.0.zip`（Git管理なしのローカルアーカイブ）

## 最終判断

**ローカルで試用できる状態:** 修正後は Python 3.12.16 / 3.11.18 で 206 件のテストが成功し、wheel の通常インストールから `--help`、`--version`、CSV テンプレート生成、inspect / plan / verify を別プロセスで実行できました。実例（実ドメイン・非公開）のオフライン計画は期待どおりで、指定した SiteGround 権威 DNS 2 台への読み取り専用照会は 32/32 件一致しました。

**実AWS・本番移行で未検証の範囲:** 実AWSアカウントでのホストゾーン作成・レコード反映・変更伝播、登録事業者の委任変更、親側 DS / DNSSEC 運用、再帰キャッシュの収束、Web / メール等の業務動作は検証していません。公開 DNS 照会は過去スナップショットに含まれる 16 レコードセットの一致確認であり、現在の SiteGround 全件一覧の網羅性証明ではありません。

## 1. 検証環境と実行コマンド

| 項目 | 値 |
| --- | --- |
| OS | Ubuntu 22.04 系（Linux 6.8.0-1060-aws, x86_64） |
| Python | 3.12.16、3.11.18 |
| dnspython | 2.9.2（指定どおり固定のまま） |
| boto3 / botocore | 1.44.23 / 1.44.23 |
| pytest | 9.2.0 |
| build | 1.6.1 |

主な実行コマンド:

```bash
python -m pip install -e '.[dev]'
python -m pytest -q
python -m build
python -m venv /tmp/dnsmove-wheeltest
/tmp/dnsmove-wheeltest/bin/python -m pip install dist/dns_move-0.1.0-py3-none-any.whl
/tmp/dnsmove-wheeltest/bin/dns-move --help
/tmp/dnsmove-wheeltest/bin/dns-move --version
```

CLI の検証は editable install や `PYTHONPATH=src` ではなく、ビルドした wheel を通常インストールした `/tmp/dnsmove-wheeltest/bin/dns-move` で実施しました。読み込まれたパッケージは `/tmp/dnsmove-wheeltest/lib/python3.12/site-packages/dns_move/__init__.py`、バージョンは `0.1.0` でした。

ローカル DNS 試験は `unshare -Urn` で分離したネットワーク名前空間に loopback を有効化し、127.0.0.1/127.0.0.2 の 53 番に一時的な権威 DNS を立てて実施しました。公開 DNS への書き込み、実AWSへの書き込み、SiteGround の設定変更は行っていません。

## 2. テスト結果

| 状態 | Python | 結果 | skip / xfail |
| --- | --- | --- | --- |
| 変更前 | 3.12.16 | 200 passed | 0 / 0 |
| 修正後 | 3.12.16 | 206 passed | 0 / 0 |
| 修正後 | 3.11.18 | 206 passed | 0 / 0 |

`python -m build` は変更前後とも成功しました。修正後の sdist には README、`examples/`、`cases/`、`tests/`、`docs/` が含まれることを確認しました。Python 3.13 は環境になく未検証です。

## 3. 検証項目の結果

| 項目 | 結果 | 根拠 |
| --- | --- | --- |
| 既存テスト再現 | PASS | 変更前 200 passed |
| 配布物ビルド | PASS | 変更前後とも sdist / wheel 成功 |
| wheel 通常インストールから起動 | PASS | ソース外でモジュールパス、version、help、init-siteground を確認 |
| `init-siteground` | PASS | `name,type,ttl,value` の CSV を生成、終了コード 0 |
| BIND / CSV の `inspect` | PASS | 同一内容で records が完全一致（9 RRsets / 10 values） |
| `plan` JSON / HTML | PASS | JSON・HTML生成、終了コード 0 |
| 除外あり / なしの比較 | PASS | 実例で除外あり 16 RRsets / 18 values、除外なし 20 RRsets / 22 values。除外ファイル未指定でも廃止 CNAME 4件は残る |
| 実例の件数 | PASS | 入力 24 values / 21 RRsets、除外後 18 values / 16 RRsets |
| 出力ファイル上書き拒否 | PASS | 既存 `--out` で終了コード 1 |
| 不正入力・不正引数 | 修正後 PASS | 修正前は argparse エラーが終了コード 2、運用エラーが stdout。修正後は終了コード 1、stderr |
| HTML エスケープ | PASS | `<script>` / `<b>` を含む TXT が素のタグとして出ないことを確認 |
| TXT の大小文字・引用符・複数断片 | PASS | 既存テストおよび追加のBIND/CSV一致確認 |
| BIND 10進 / Route 53 8進エスケープ | PASS | 既存テスト、独立したランダムTXT往復 500件で差異なし |
| 数字前のリテラルバックスラッシュ | PASS | 既存テストと手動確認で誤変換なし |
| Route 53 `\052` ワイルドカード | PASS | 既存テスト |
| 末尾ドット・相対名 | PASS | 既存テスト、BIND/CSV一致確認 |
| 重複・TTL不一致・複数CNAME・ゾーン外 | PASS | 既存テストで拒否を確認 |
| 未対応型・`$INCLUDE` / `$GENERATE` | PASS | 既存テストで明示拒否を確認 |
| 模擬AWS prepare→apply→status | PASS | 成功系で ChangeResourceRecordSets が1回だけ。PENDING receipt / status を確認 |
| 模擬AWS拒否系 | PASS | wrong domain、改変 artifact、未確認 inventory、wrong/private zone、stale target はすべて終了コード 1 かつ変更 API 0回 |
| 競合と明示 update | PASS | 既存値差異は終了コード 2・変更 API 0回。`--allow-update` 時だけ UPSERT + CREATE を生成 |
| boto3サービスモデル | PASS | Stubber / botocore validate の既存テスト |
| ローカルUDP/TCP権威DNS | PASS | 15シナリオで PASS/FAIL/INCOMPLETE と 0/2/3 の対応を確認 |
| 公開DNS照会 | PASS | `ns1.siteground.net` / `ns2.siteground.net` で 32/32 matched。`dig` の独立結果とも一致 |
| macOS / Windows 実機 | 未実施 | 今回の対象外環境。Linuxのみ |
| 実AWS / 本番委任切替 | 未実施 | 依頼で禁止。必要な事前確認は下記 |

## 4. 発見・修正した不具合

### 4.1 TCP切断が検証不能として扱われない

- **影響:** UDP切り詰め後のTCP再照会で、権威サーバーが接続を途中切断すると `EOFError` が検証レポートへ変換されず、CLI が汎用エラー終了コード 1 でした。DNS検証不能は仕様上 INCOMPLETE / 終了コード 3 であるべきです。
- **再現:** ローカル隔離環境でUDPにはTCフラグを返し、TCP接続をDNS長ヘッダー返却前に閉じる。修正前は出力JSONが `phase: started` のまま残り、検証結果が生成されない。
- **原因:** DNS照会側と権威サーバー名解決側の例外捕捉が `dns.exception.DNSException`、`OSError` 等で、`EOFError` を含んでいなかった。
- **修正:** `EOFError` を通信失敗として捕捉し、該当行を `error` / INCOMPLETE として残すようにした。
- **回帰テスト:** TCPフォールバックEOF、権威名解決EOF。修正前は前者が `EOFError` で失敗することを確認。修正後の実通信確認では `tcp-fallback-fails` が終了コード 3 / INCOMPLETE。

### 4.2 Unicode権威サーバー名が暗黙にIDNA変換される

- **影響:** `--server` に Unicode 名を指定すると、dnspython が暗黙に変換した別名へ問い合わせる可能性があった。例: `faß.de` → `fass.de`、`example。com` → `example.com`。仕様は Unicode 名の自動変換拒否です。
- **再現:** `verify_records(..., ["bücher.example"])` で、修正前は解決先が `xn--bcher-kva.example.` に変換されて resolver へ渡る。
- **原因:** verify の権威サーバー名だけ ASCII/Punycode 前置検査がなかった。ドメイン名・レコード名側には検査があった。
- **修正:** verify の server 文字列が ASCII でなければ ValueError にし、DNS解決へ進まないようにした。
- **回帰テスト:** `bücher.example`、`faß.de`、`example。com` を拒否。修正後CLIでは終了コード 1、stderr に `Use ASCII/Punycode DNS names...` を確認。

### 4.3 引数エラーが DNS 不一致と同じ終了コード 2 になり、運用エラーが stdout へ出る

- **影響:** 必須引数不足などの argparse エラーが終了コード 2 になり、仕様上の DNS FAIL / 計画競合と区別できなかった。また入力エラー等は stdout に出ていたため、stdout を機械処理結果として扱う利用で紛らわしい。
- **再現:** 修正前 `dns-move inspect` は終了コード 2。`bad..example` 指定の inspect は終了コード 1 だが `ERROR` が stdout。
- **原因:** argparse 既定の終了コード 2 をそのまま使い、例外表示も stderr 指定がなかった。
- **修正:** argparse エラーを終了コード 1 に統一し、中断・入力・AWS/DNSエラーの診断を stderr へ出力するようにした。成功時の結果表示は従来どおり stdout。
- **回帰テスト:** 引数不足が終了コード 1 / stderr、不正ドメインが終了コード 1 / stdout空 / stderr表示。修正前は終了コード 2 で失敗することを確認。

## 5. CLI出力例と成果物の場所

公開DNS照会（修正後 wheel）:

```text
PASS: validation-output/cli/case-source-check-after.json {"total": 32, "matched": 32, "mismatched": 0, "errors": 0, "warnings": 0}
```

Unicode server 拒否（修正後 wheel）:

```text
rc=1
stderr=ERROR: Use ASCII/Punycode DNS names (xn--...); Unicode names are not converted automatically
```

主な生成物:

- `validation-output/cli/case-inspection.json`
- `validation-output/cli/case-plan.json`
- `validation-output/cli/case-plan.html`
- `validation-output/cli/case-plan-unexcluded.json`
- `validation-output/cli/case-source-check-after.json`
- `validation-output/cli/case-source-check-after.html`
- `validation-output/localdns/results.json`
- `validation-output/awsfake/prepared.json`
- `validation-output/awsfake/receipt.json`
- `validation-output/tricky/html-plan.html`

検証ログは `validation-output/*.log`、独立した `dig` 出力は `validation-output/dig-independent.txt` に保存しました。

## 6. 模擬AWS・ローカルDNS・公開DNSで確認できた範囲

**模擬AWS:** 実プロファイル・SSO・インスタンスメタデータへはフォールバックしない、プロセス分離した fake boto3 と既存 Stubber テストで確認しました。成功系では prepare が読み取り専用、apply が1回だけ変更 API を呼び、status が ChangeInfo を読むことを確認しました。拒否系では AWS 変更 API が 0 回であることをログで確認しました。実AWS API 応答、権限、スロットリング、リージョン/エンドポイント挙動は未検証です。

**ローカルDNS:** 正値一致、値差、NXDOMAIN、NODATA、CNAME返却、timeout、SERVFAIL、REFUSED、AAなし、UDP→TCPフォールバック、TCP失敗、一部IP失敗、TTL差、strict TTL、TXT断片吸収を実通信で確認しました。権威サーバーは検証用の合成応答であり、実DNS実装の全挙動を代表しません。

**公開DNS:** 実ドメイン（非公開）の過去スナップショット由来の移行対象 16 RRsets について、SiteGroundの2台の権威DNSで値が一致しました。TTL差警告もありませんでした。`dig` の出力も同じ値でした。現行の全件一覧の網羅性、削除対象の不存在、未知の名前、親側委任、DNSSEC検証は証明していません。

## 7. 未解決・実AWSで試す前に必要な確認

1. SiteGround管理画面で現在の全レコードを再確認し、計画作成時にだけ `--inventory-confirmed` を付ける。
2. 使い捨てドメインまたは検証用ホストゾーンで、実AWSの IAM 権限、ゾーン作成、prepare/apply/status、INSYNC までの伝播を確認する。
3. Alias、加重・レイテンシ・地理・フェイルオーバー、ヘルスチェック、子委任、DS/DNSSECが対象ゾーンにないか確認する。ある場合は自動更新しない方針を再確認する。
4. 親側 DS / DNSSEC を無効化・移行する手順と、登録事業者でのNS/DS変更手順を別途決める。
5. 旧TTLと委任キャッシュ期間を考慮し、新旧DNSの並行運用、監視、ロールバック条件を決める。
6. Python 3.13、macOS、Windowsで配布物を使う場合は追加検証する。

## 8. 修正の範囲

変更は `src/dns_move/verification.py`、`src/dns_move/cli.py`、および回帰テスト `tests/test_verification.py`、`tests/test_aws_cli.py` に限定しました。無関係なリファクタリング、新機能、dnspython の固定バージョン変更、実例データの書き換え、`--inventory-confirmed` の付与は行っていません。
