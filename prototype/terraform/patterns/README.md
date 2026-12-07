# 代表的な構成での実験

<!-- derived-from ../../../docs/terraform-flow.md -->

代表的なインフラの構成 12 個を Terraform で書きました。それぞれについて、`infracle import terraform` がモデルに正しく写すか、`infracle diagram` が正しく描くかを確かめた記録です。各ディレクトリの中身は次のとおりです。

| ファイル | 中身 |
|---|---|
| `main.tf` | 構成 |
| `expected.md` | 出力を見る前に書いた、設計者の期待 |
| `state.json` | 下の道具で作った state |
| `generated.infra` | 生成したモデル |
| `intent.infra` | 手で書いた残り |
| `findings.md` | 期待と実際の比較 |
| 図 (`.mmd` と `.png`) | 3 つのビュー |

## state の作り方

[mockstate.py](./mockstate.py) は、クラウドのアカウントなしで `terraform show -json` の形の state を書きます。`terraform test` のモックのプロバイダーで構成を `apply` まで走らせるので、参照の値は本物の `apply` と同じ流れで決まります。

`shop.tf` と `gshop.tf` で、手で作った fixture と比べました。違いは、API が既定値で埋める属性と、手の fixture が埋め忘れていたリスナーの転送先だけでした。

実験で分かった、道具の限界は次のとおりです。どれもモックのせいで、infracle の誤りではありません。

- プロバイダーの別名 (`alias`) を扱えません。`aws-static-site` と `aws-multiregion-dr` は、別名に対応した写し `mockstate_alias.py` を使いました。
- 作り物の真偽値と数値は残ります。Cloudflare のロードバランサーが `enabled = false`、重みが 0 になりました。
- `data "aws_iam_policy_document"` の `json` は、JSON になりません。
- `aws_iam_role.id` がロールの名前になりません。`aws_lambda_event_source_mapping.function_arn` は null になります。`aws-serverless/fixstate.py` が埋めています。
- 実行時に API が決める値は、構成に書く必要があります。EC2 と RDS のゾーン、GCP のインスタンスのネットワーク、Cloud SQL の公開 IP がこれに当たります。
- 並行して走らせると、プロバイダーとのハンドシェイクがときどき失敗します。走らせ直すと通ります。

## 構成と結果

| 構成 | 生成の結果 | 要点 |
|---|---|---|
| `aws-3tier-asg` | ネットワークは正確 | ASG が写らず、`check` が `RoleUnderfilled` で落ちる。ALB が必要とされない |
| `aws-single-nat` | 正確 | ゾーン 1c のアプリが 1a の NAT に頼ることを、生成した経路から正しく出した |
| `aws-ecs-aurora-redis` | ネットワークと ALB だけ | ECS、Aurora、ElastiCache が写らない。Aurora のリーダーを消しても `drift` は `ok` |
| `aws-serverless` | Lambda、SQS、SNS は正確 | API Gateway と DynamoDB が写らない。メッセージの流れがどの図にも描かれない |
| `aws-static-site` | 何も写らない | CloudFront、S3、Route 53 は、どれも `// not modeled` |
| `aws-multiregion-dr` | 2 リージョンとも正確 | リージョンをまたぐレプリカが、元とのつながりのない単体の DB になる |
| `aws-tgw-hub-spoke` | 配置は正確 | Transit Gateway の経路が写らず、すべての接続が `Unreachable`。手で直すと、ゾーンの区別が失われる |
| `aws-eks` | 子モジュールまで正確 | EKS のクラスターとノードグループが写らない |
| `aws-single-az` | 完全に正確 | ずれは図だけ |
| `gcp-global-lb-2region` | 正確 | MIG のロールが空。ロードバランサーがバックエンドに依存しない |
| `gcp-cloudrun-sql` | Cloud Run と Cloud SQL は正確 | Memorystore が写らない |
| `cloudflare-front-aws` | モジュールをまたいでオリジンを解決 | ルートドメインの CNAME が、架空の外部オリジンになる |

## 見つかったずれ

利用者を誤らせる度合いの順に並べます。

### 1. 楽観的な判定 (実際より強く見える)

利用者が気づかないまま、満たしていない検査を `met` と読む誤りです。最も重いものです。

| ずれ | 構成 | 再現 |
|---|---|---|
| **P21 で直した。** ロードバランサーが転送先のロールに依存しない。手で `requires` を書かないと、バックエンドを失っても入口は生きる。今の生成器は `requires` と入口のロール `<名前>Entry` を書く ([terraform.md の入口と転送先](../../../docs/terraform.md#入口と転送先))。この表の各構成の `generated.infra` と `intent.infra` は、直す前の出力のまま残す | `gcp-global-lb-2region`、`gcp-cloudrun-sql`、`cloudflare-front-aws`、ALB と NLB のすべて | `gcp-global-lb-2region/probe-lb-no-requires/`: `survives(Shop, LoseTokyo): met`。`requires` を書くと `unmet` |
| Transit Gateway をゾーンの区別のない 1 つの部品にするので、ゾーンにとどまる経路が別のゾーンの NAT を通る | `aws-tgw-hub-spoke` | `probe-affinity.infra`: `survives(App1AOut, LoseNatA): met`。ゾーンごとに分けた `probe-per-zone-tgw.infra` では `unmet`。AWS の振る舞いは文書から読んだもので、測っていない |
| Cloudflare のルートドメインの CNAME が自分のゾーンのロードバランサーを指すと、架空の外部オリジンを作る | `cloudflare-front-aws` | ルートドメインは、AWS の 2 リージョンを両方失っても生きる |
| 写らないリソースへの依存が、判定から黙って消える。`drift` も気づかない | `aws-ecs-aurora-redis`、`gcp-cloudrun-sql` ほか | Aurora のリーダーを state から消しても、`drift` は `ok` で終了コード 0 |
| リージョンをまたぐ非同期のレプリカを、同期のフェイルオーバーと区別して書けない。1 つのロールにまとめると、データの損失が 0 秒になる | `aws-multiregion-dr` | `meetsRpo(Order, DestroyTokyo): met (loss 0s ... replication sync)` |

### 2. 写らないリソース

写らないことは文書に書かれており、`// not modeled` の行で分かります。ただし、対応するプリセットがあるのに使っていないものが多くあります。

| リソース | プリセット |
|---|---|
| Aurora | `AuroraMultiAz` |
| ElastiCache | `ElastiCacheMultiAz` |
| ECS | `EcsTask`、`EcsMultiAz` |
| DynamoDB | `DynamoDb` |
| CloudFront | `CloudFront` |
| Route 53 | `Route53HostedZone` |
| S3 | `S3Standard` |
| Memorystore | `MemorystoreRedisStandard` |
| EKS、API Gateway | なし |

ASG、MIG、ECS、EKS のノードグループ、サーバーレス NEG は、メンバーのないロールになります。生成しただけのモデルは `check` が `RoleUnderfilled` で落ち、図も描けません。[terraform.md](../../../docs/terraform.md#対応表-t1aws) は、この診断を `EmptyRole` と書いています。名前が実際と合いません。

### 3. 言語で書けないこと

- **フェイルオーバーのロールへの接続:** `Flow` の `to` にロールを書けません (`WrongKind`)。プライマリを指すと、プライマリのゾーンが偽の単一障害点になります。
- **動いているインスタンスの外向き通信:** 「今動いているほうのインスタンスから外へ出る」ことを、ロールのメンバーに `requires` を足す `override` でしか書けません。その `requires` は、同じロールを使うすべてのサービスに及びます。
- **ロールの入れ子:** ロールを入れ子にできないので、ゾーン内の同期のフェイルオーバーと、リージョンをまたぐ非同期の昇格を 1 つに書けません。

### 4. 図

- **サービスが必要としない接続:** これを守る対象として描くので、ゾーンやリージョンが赤い `SPOF` になります。ゾーンを失っても生きる検査が `met` なのに、そう見えます。5 つの構成で起きました。これは [diagram.md](../../../docs/diagram.md#アーキテクチャの図) の規則どおりですが、誤解を招きます。
- **中身のない枠:** 線のないラベルとして描かれ、隣の部品と重なります。IGW がゾーン 1c にあるように見え、バケットがゾーン 1a にあるように見えました。
- **線の省き方:** 推移簡約が、ほかの接続の線を通って届く依存を消します。アプリ 1a から DB プライマリへの線が消えました。
- **メッセージの流れ:** キューとトピックの `senders` と `deliversTo` を、どの図も描きません。
- **向きと名前:** Cloudflare のゾーンがオリジンの下流に描かれます。DNS のフェイルオーバーに `replica` と付きます。
- **配置の図:** 横に長すぎて、文字が読めません。

### 5. 文書

- `EmptyRole` と `RoleUnderfilled` の食い違い (上)。
- [terraform-flow.md](../../../docs/terraform-flow.md#置き方) の例に `import` の行がありません。`import` は `extends` より前に書く必要があり、逆にすると構文の誤りです。
- Transit Gateway の静的な経路が 1 つでもあると、文書が約束するサブネットごとのメモが出ません。
- S2b は、インスタンステンプレートのネットワークをサブネットワークから補いません。T3 の文書は補うと書いています。

## 正しく写ったもの

- **ネットワーク:** VPC、サブネット、経路表、ゾーンごとの NAT と NAT 1 つの構成、IGW。
- **データベースとセキュリティ:** RDS Multi-AZ、セキュリティグループ。
- **Terraform の書き方:** 子モジュール、プロバイダーの別名を使った 2 リージョン。
- **Cloudflare:** モジュールをまたぐオリジンの解決。
- **GCP:** Cloud SQL HA、Cloud Run。
- **サーバーレス:** Lambda、SQS、SNS の送り手と受け手。
- **1 つのゾーンだけの構成:** すべて正確に写りました。
