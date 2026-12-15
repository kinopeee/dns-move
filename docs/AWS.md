# AWSの準備と権限

dns-moveでRoute 53へ反映するために必要な、IAM権限、認証、実行手順、エラー時の対応をまとめる。コマンドごとの変更有無と必要な権限の一覧は、[READMEの表](../README.md#コマンドごとの変更有無と必要なiam権限)を参照。

> 2026-12-15に、実際のAWSアカウントのテスト用ホストゾーン（親ゾーンからの委任なし、新規14レコードセット）で、「反映まで行う場合」のポリシーを使い、`prepare --zone-id`、`apply`、`status` の成功と、`verify --target` の全件一致を確認した。
>
> `--create-zone`、`--allow-update` による更新、`DELETE` が拒否されること、ネームサーバーの切り替えは、**実際のAWSでは未検証**。本番の前に、使い捨てのホストゾーンで確認することを勧める。

## 1. ホストゾーンを用意する

**先に管理者がパブリックホストゾーンを作り、dns-moveには `--zone-id` で渡す方法を勧める。** 対象を1つのゾーンに限定した権限で実行できるため。

```bash
aws route53 create-hosted-zone --name example.com --caller-reference "manual-$(date +%s)" --profile admin-profile
```

出力の `HostedZone.Id`（`/hostedzone/Z...`）のうち、`Z` 以降がゾーンID。`--create-zone` でdns-moveに作らせることもできるが、ゾーンIDが事前に決まらないため、広い権限が必要になる（後述）。

どちらの方法でも、ホストゾーンには月額料金とクエリ料金がかかる。2026年12月時点の公式料金表では、最初の25ゾーンは1ゾーン月額0.50 USDで、日割りはない。作成から12時間以内に削除したゾーンの月額料金はかからない。最新の料金は[公式の料金表](https://aws.amazon.com/route53/pricing/)で確認する。

## 2. IAM権限を付ける

`ZXXXXXXXXXXXXX` を実際のゾーンIDに置き換える。中国・GovCloudなどでは、ARNの `arn:aws:` も変わる。

### 確認だけを行う場合（`prepare --zone-id`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadTargetZone",
      "Effect": "Allow",
      "Action": [
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets"
      ],
      "Resource": "arn:aws:route53:::hostedzone/ZXXXXXXXXXXXXX"
    }
  ]
}
```

この権限ではレコードを変更できない。計画を確認する人と、反映する人を分けたい場合に使う。

### 反映まで行う場合（`prepare --zone-id`、`apply`、`status`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadTargetZone",
      "Effect": "Allow",
      "Action": [
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets"
      ],
      "Resource": "arn:aws:route53:::hostedzone/ZXXXXXXXXXXXXX"
    },
    {
      "Sid": "WriteRecordsWithoutDelete",
      "Effect": "Allow",
      "Action": "route53:ChangeResourceRecordSets",
      "Resource": "arn:aws:route53:::hostedzone/ZXXXXXXXXXXXXX",
      "Condition": {
        "ForAllValues:StringEquals": {
          "route53:ChangeResourceRecordSetsActions": ["CREATE", "UPSERT"]
        }
      }
    },
    {
      "Sid": "ReadChangeStatus",
      "Effect": "Allow",
      "Action": "route53:GetChange",
      "Resource": "arn:aws:route53:::change/*"
    }
  ]
}
```

- dns-moveはレコードを削除しないため、`Condition` で `DELETE` を許可の対象から外している。`--allow-update` を使わないなら `UPSERT` も外せる。
- ほかのポリシーで `route53:*` などを許可していると、この制限は効かない。専用のロールに付ける。
- 反映後に手作業でレコードを削除して戻す場合は、このロールではできない。管理者の権限で行う。

### `--create-zone` を使う場合の追加権限

`CreateHostedZone` と `ListHostedZonesByName` は対象のゾーンを指定できないため、`Resource` は `*` になる。作成直後のゾーンも読み取るので、読み取り権限もすべてのゾーンに広げる。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CreateAndFindZones",
      "Effect": "Allow",
      "Action": [
        "route53:CreateHostedZone",
        "route53:ListHostedZonesByName"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ReadAnyZone",
      "Effect": "Allow",
      "Action": [
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets"
      ],
      "Resource": "arn:aws:route53:::hostedzone/*"
    }
  ]
}
```

ゾーンができたら、`apply` には作成されたゾーンIDに限定した「反映まで行う場合」のポリシーを使う。

## 3. 認証する

dns-moveに認証情報を渡す引数はない。AWS CLIと同じプロファイル、環境変数、実行環境のロールを使う。長期のアクセスキーより、IAM Identity Center（SSO）やロールの一時的な認証情報を勧める。

```bash
aws sso login --profile my-aws-profile
aws sts get-caller-identity --profile my-aws-profile
```

2つ目のコマンドで、**意図したアカウントとロールか**を必ず確認する。`prepare`、`apply`、`status` には同じ `--profile` を付ける。省略すると、標準の認証チェーンで見つかった認証情報を使う。

## 4. 確認してから反映する

`--dry-run` オプションはない。`prepare --zone-id` が、実際の移行先と比較して送信予定の変更を示す、読み取り専用の確認手順になる。

```bash
dns-move plan --domain example.com --input source.zone --inventory-confirmed --out output/plan.json --html output/plan.html
dns-move prepare --plan output/plan.json --zone-id ZXXXXXXXXXXXXX --profile my-aws-profile --out output/prepared.json --html output/prepared.html
```

`prepared.html` で変更内容、除外、確認事項を確認する。**次の `apply` は確認プロンプトを出さず、そのまま書き込む。**

```bash
dns-move apply --plan output/prepared.json --confirm-domain example.com --profile my-aws-profile --out output/receipt.json
dns-move status --receipt output/receipt.json --profile my-aws-profile --out output/status-1.json
dns-move verify --plan output/prepared.json --target --out output/target-check.json --html output/target-check.html
```

`status` が `INSYNC` になってから `verify --target` で照合する。`verify` はDNSへの照会だけなので、IAM権限は要らない。

## 5. ネームサーバーを切り替える

dns-moveは切り替えを行わない。ドメインの登録先で作業する。以下は[AWSの公式手順](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/migrate-dns-domain-in-use.html)の要点で、実施前に原文を確認する。

1. 現在のDNS事業者側と、Route 53側の両方で、NSレコードのTTLを60〜900秒に下げる。dns-moveはゾーン直下のNSを変更しないため、手作業になる。事業者によっては変更できない。
2. DNSSECを使っている場合は、切り替え前に親ゾーンのDSレコードを削除する。
3. 以前のTTLが切れるまで待つ。AWSの手順では2日間。
4. 現在のネームサーバーを控えてから、登録先の設定をRoute 53の4台に置き換える。4台の名前は `prepared.json` の `target.name_servers` にある。
5. Webとメールを監視する。問題があれば、控えておいた元のネームサーバーに戻す。
6. 安定したら、NSレコードのTTLを172800秒に戻す。必要ならDNSSECを設定し直す。

旧DNSのレコードは、切り替え後もしばらく残しておく。

## エラーが出たとき

dns-moveは既存の出力ファイルを上書きしない。失敗した場合もファイルは残るので、**再実行時は `--out` に新しい名前を指定する**。

| 表示 | 原因と対応 |
| --- | --- |
| `Unable to locate credentials` | 認証情報がない。`aws sso login` などで認証し、`--profile` を確認する |
| `The config profile (...) could not be found` | プロファイル名の誤り。`aws configure list-profiles` で確認する |
| `AccessDenied` | メッセージにある操作（例: `ListResourceRecordSets`）の権限がない。上のポリシーとゾーンIDを照合する |
| `Hosted zone name does not match the plan domain` | 別のドメインのゾーンIDを指定している |
| `A public zone already exists for this domain` | 同名のゾーンがある。表示されたIDを確認し、`--zone-id` で指定する |
| `Source inventory not confirmed` | 元の全レコードと照合したうえで、`plan` に `--inventory-confirmed` を付けて作り直す |
| `Target records changed after preparation` | `prepare` の後に移行先が変わった。`prepare` からやり直す |
| `File exists` | 出力ファイルが既にある。新しい名前を指定する |

### `apply` が途中で失敗したとき

`receipt.json` の `phase` で状況を判断する。

| `phase` | 状態 | 対応 |
| --- | --- | --- |
| `started` | 送信前の検査で停止した。変更は送信していない | エラーの原因を直して再実行する |
| `apply_requested` | 送信を試みたが、成功の応答を得ていない | `AccessDenied` ならAWSが拒否しており、変更されていない。タイムアウトや通信切断なら、**反映済みの可能性がある** |
| `submitted` | AWSが受け付けた | `status` で `INSYNC` を確認する |
| `no_changes` | 移行先が既に計画どおりだった | 対応は不要 |

反映済みか分からないときは、同じ `plan.json` で `prepare` を新しい出力名でもう一度実行する。全レコードが `unchanged` に入り、`changes` が空なら反映済み。`changes` に残っていれば未反映なので、内容を確認して `apply` する。

## 公式資料

- Route 53のアクション、リソース、条件キー: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonroute53.html
- Route 53のIAM条件の指定: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html
- Route 53の料金: https://aws.amazon.com/route53/pricing/
- 使用中のドメインの移行: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/migrate-dns-domain-in-use.html
