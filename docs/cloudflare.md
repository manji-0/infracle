# Cloudflare

<!-- constrained-by ./presets.md#import-と組み込みモジュール -->
<!-- constrained-by ./terraform.md#t3-gcp -->

この文書は、Cloudflare を infracle のモデルに入れる方法を定めます。組み込みモジュール `cloudflare` と警告 `PerfectSla` (C1)、Terraform の state からの生成と食い違いの検査 (C2) の 2 段です。

## 問い

- オリジンの前に置いた Cloudflare は、サービスの稼働の何に効くか。Cloudflare が止まれば、オリジンが動いていても利用者には届かない。この依存を、単一障害点として見られるか。
- Cloudflare のロードバランサーが複数のオリジンに振り分けるとき、オリジンの冗長性はどこまで効くか。
- `--basis sla` で、Cloudflare の契約上の 100% を、実際に止まらないことと取り違えないか。

## 方針

- **ゾーンを 1 つのコンポーネントと、1 つのロール (エッジ) にします。** Cloudflare の SLA は、プランごとに「サービス」全体を測ります。ゾーン (ドメイン) のプランが SLA を決めるので、ゾーンを 1 つのコンポーネントにします。ロールの `requires` はロールと接続しか指せないので、ゾーンのコンポーネントが果たすロールを 1 つ作り、それを「エッジ」と呼びます。エッジのデータセンターごとの故障は、SLA もモデルも区別しません。
- **プロキシするホスト名を 1 つのロールにします。** ロードバランサーと、プロキシする DNS レコードのホスト名は、オリジンをメンバーに持つロールです。ロールはエッジを `requires` します。オリジンがすべて動いていても、ゾーンが止まればロールは止まります。
- **100% の SLA はそのまま読み、警告を出します。** Route 53 と Cloud DNS と同じ規則です ([presets.md](./presets.md#ユーザーが決めること))。

試した結果、ゾーンをコンポーネントのまま `requires` に書くと `WrongKind` (「a role or a flow」を求める) のエラーになりました。エッジのロールを挟む形で `check` が通り、カットセットは [C2 の例](#c2-の例) のとおりに出ました。

## C1 組み込みモジュール `cloudflare`

<!-- constrained-by ./presets.md#プリセットが持つ制約 -->

| 型 | 根 | `sla` | 制約 | 出典 |
|---|---|---|---|---|
| `BusinessProxy` | `Component` | 100 | `type: "cdn"` | https://www.cloudflare.com/business-sla/ |
| `EnterpriseProxy` | `Component` | 100 | `type: "cdn"` | https://www.cloudflare.com/enterprise_support_sla/ |
| `R2` | `Component` | 99.9 | `type: "object_store"` | https://www.cloudflare.com/r2-service-level-agreement/ |

型の名前は、障害ドメインの `Zone` と紛れないように、ゾーンではなくプロキシと呼びます。`R2` の `type` は、`aws` と `gcp` のオブジェクトストレージと同じ語 `object_store` です。

引用は 2026-12-04 に取得した文面です。[presets/SOURCES.md](../presets/SOURCES.md) に同じ書式で加えます。

- Business: "1.1 100% Uptime. The Service will serve Customer Content 100% of the time without qualification."
- Enterprise: "2.2. 100% Uptime . The Service will serve Customer Content globally 100% of the time."
- R2: "2.1. Cloudflare will provide a Monthly Uptime Percentage of 99.9% for Customer's use of R2 (" Service Level Objective ")." ページは、請求の手続きと除外に Enterprise の SLA の条項を使うと書きます。R2 の SLA が Enterprise の契約だけに付くかは、ページから読み切れません。ラベルにそう書きます。

**置き場所の制約は付けません。** どれもリージョンに置かれません。`CloudLoadBalancing` と同じく、型は `scope` を持たず、宣言に `scope: "global"` を書きます。

**入れないもの:** Free と Pro のプランには SLA のページがありません。型を作らず、生成は素の `Component` を書きます。Load Balancing、Workers、Tunnel には、個別の SLA を見つけていません。ロードバランサーは、ゾーンのサービスの一部として、ゾーンの SLA で数えます。

**モジュールの順:** 組み込みモジュールは `aws`、`gcp`、`cloudflare` の順です。`infracle presets` の一覧と、生成するファイルの `import` の行は、この順です。3 つのモジュールの型の名前は重なりません (T3 のテストが確かめます)。

### 100% の SLA の警告

`--basis sla` で、稼働率を計算する事象の `sla` が 100 のとき、警告 `PerfectSla` を出します。

| 診断 | 重さ | 条件 |
|---|---|---|
| `PerfectSla` | 警告 | `--basis sla` で、検査の対象が依存する事象の `sla` が 100。事象ごとに 1 つ |

メッセージの例です。

```text
warning[PerfectSla]: `CfZoneShop` has sla 100: under --basis sla it never fails, so no availability figure counts its outages; a 100% SLA promises credits, not availability; write `estimate` to count them
```

- 対象は、`avail`、`impact`、`verify` が `--basis sla` で読む事象です。`cuts` は数値を読まないので出しません。ゾーンは、数値によらずカットセットに現れます。
- `--basis estimate` では出しません。`estimate` は利用者の見積もりで、100 と書いたのは利用者自身だからです。
- **依存する事象** は、コマンドが数値を読む対象の、`--basis sla` の回路の台 (support) にある事象です。数値が `not decided` でも、台にあれば出します。
  - `avail` は、サービスの稼働率 (hard の回路) と、soft 依存も数えた稼働率 (`full`)、接続と回線の稼働率を読みます。この 4 つの台の和です。
  - `impact` は、重要度の表をサービスの hard の回路から読みます。その台だけです。影響範囲の表は、事象ごとの水準だけで、数値を読みません。soft 依存の先だけにある事象には、`impact` は警告を出さず、`avail` は出します。
  - `verify` は `avail` と同じです。
  - 契約 (`sla`) を持つロールやノードに覆われた事象は、`--basis sla` の回路から畳まれて台にありません。その事象の `sla` は読まれないので、警告を出しません。どのロールにも属さない事象も同じです。
  - 対象は `sla` が 100 の基本事象すべてで、型が組み込みかどうかによりません。宣言に `sla: 100` と書いたコンポーネントや、`sla: 100` のロールにも出します。
- 警告は、`check` の警告と同じ並び (エラーが先、ソース順) に入ります。終了コードは変わりません。
- 既存の組み込みの型 `aws.Route53HostedZone` と `gcp.CloudDns` (どちらも 100) を使うモデルにも出ます。サンプルの `--basis sla` の出力に、この警告の行が加わります。**ほかの行は変わりません。** C1 で許す出力の差は、この警告の行と、`infracle presets` の一覧に加わる 3 行だけです。

## C2 Terraform からの生成

<!-- constrained-by ./terraform.md#t2-の食い違いの検査 -->

### C2 の対応表

| Terraform のリソース | 生成する宣言 | 読む属性 |
|---|---|---|
| `cloudflare_zone` | コンポーネントとエッジのロール (`needs: 1`)。コンポーネントの型は、プランが `business` なら `BusinessProxy`、`enterprise` なら `EnterpriseProxy`、それ以外は `Component` (`type: "cdn"`)。どれも `scope: "global"`、`attaches` は `Internet`、`fulfils` はエッジ | `plan.legacy_id` |
| `cloudflare_zone_subscription` | 何も作らない。プランはゾーンの `plan` から読む | |
| `cloudflare_load_balancer` | ロール (`needs` は[下の規則](#ロードバランサーのメンバー))、`requires` はゾーンのエッジ | `zone_id`、`name`、`enabled`、`default_pools`、`fallback_pool`、`region_pools`、`pop_pools`、`country_pools` |
| `cloudflare_load_balancer_pool` | ロードバランサーのロールのメンバーに畳み込む | `enabled`、`minimum_origins`、`monitor`、`origins` |
| `cloudflare_load_balancer_monitor` | 何も作らない。プールの `monitor` があるかだけを読む | |
| `cloudflare_dns_record` (`proxied` が真、型が `A`、`AAAA`、`CNAME`) | ホスト名ごとに 1 つのロール (`needs` は[下の規則](#プロキシするレコード))、`requires` はゾーンのエッジ | `zone_id`、`name`、`type`、`content`、`proxied` |
| `cloudflare_dns_record` (それ以外) | 何も作らない。`// not modeled:` に並べる | |
| `cloudflare_r2_bucket` | `R2`、`scope: "global"` | |
| (state にないオリジン) | `Component`、`type: "origin"`、`scope: "external"`、`attaches` は `Internet`、`address` はオリジンのアドレス | オリジンの `address` |

- **名前:** Cloudflare の宣言の名前は、アドレスの `cloudflare_` を `Cf` に替えて作ります。`cloudflare_zone.shop` は `CfZoneShop`、そのエッジは `CfZoneShopEdge` です。外部のオリジンは `CfOrigin` とアドレスから作ります。
- **オリジンのメンバー:** オリジンが state の宣言なら、その宣言の `fulfils` にロールを加えます。オリジンの宣言は、AWS や GCP の規則がすでに作ったものです。
- **ロールが表す範囲:** ロールのメンバーはオリジンの宣言だけです。オリジンが GCP のロードバランサーなら、その背後のインスタンスは含みません。背後への依存は、T1 と同じく利用者が書き足します。

### 言語への追加

| 追加 | 付く型 | 値 | 意味 |
|---|---|---|---|
| 項目 `address` | `Component` | 文字列 | このコンポーネントが表すホスト名か IP アドレス。`drift` だけが読む。state にないオリジンを、`label` によらず照らすため |

`label` で照らさない理由は、T2 の `cidr` と同じです ([terraform.md](./terraform.md#言語への追加-1))。利用者は「AWS 側の ALB」のように `label` を書き換えたくなります。

### オリジンの解決

オリジンの `address` (レコードでは `content`) を、state のリソースの次の属性と比べます。一致したリソースの宣言がメンバーです。

| リソース | 属性 |
|---|---|
| `aws_lb` | `dns_name` |
| `aws_instance` | `public_ip`、`public_dns` |
| `aws_eip` | `public_ip` (関連付けた `instance` の宣言) |
| `google_compute_global_forwarding_rule`、`google_compute_forwarding_rule` | `ip_address` |
| `google_compute_instance` | `network_interface[].access_config[].nat_ip` |

- 一致がなければ、アドレスごとに 1 つの外部のコンポーネントを作り、`// note:` に残します。別の state にあるオリジンは、こうなります。
- 2 つ以上のリソースが一致すれば、どれも選ばずに外部のコンポーネントにし、`// note:` に残します。
- 大文字と小文字は区別しません。末尾の `.` は除いて比べます。

### ロードバランサーのメンバー

Cloudflare の文書 (2026-12-05 に取得) が根拠です。

- 振り分け: "If the active pool becomes unhealthy, traffic goes to the next pool in order." 順を使わない振り分け方 (`steering_policy`) でも、"Traffic is distributed across all remaining pools according to the traffic steering policy." どの振り分け方でも、健全なプールが 1 つあれば届きます。([Health details](https://developers.cloudflare.com/load-balancing/understand-basics/health-details/))
- 予備のプール: "Fallback pools are important because traffic still might be coming to your load balancer even when all the pools are unreachable (disabled or unhealthy). Your load balancer needs somewhere to route this traffic, so it will send it to the fallback pool." (同じページ)
- 監視のないプール: "When no monitor is attached to a pool, the health status is not considered during steering." (同じページ)
- 重さ 0: "An endpoint with a weight of **0** should not receive any traffic sent to that pool (though the endpoint will still receive health monitor requests)." ([Origin-level steering](https://developers.cloudflare.com/load-balancing/understand-basics/traffic-steering/origin-level-steering/))

使うプールは、`default_pools` と `fallback_pool` のうち、`enabled` が偽でないものです。オリジンは、`enabled` が偽でなく、`weight` が 0 でないものです。

| 条件 | ロール |
|---|---|
| 使うプールのどれかに `monitor` がない | `default_pools` の最初のプールだけを使い、`needs` はその使うオリジンの数。健全かどうかを見ずに振り分けるので、どのオリジンが止まっても一部の要求が失敗するとみなします。`// note:` に残す |
| 使うプールが 1 つ | `needs` はそのプールの `minimum_origins`、メンバーはそのオリジン |
| 使うプールの `minimum_origins` がすべて 1 | `needs: 1`、メンバーは使うプールのオリジンの和集合。プールは、オリジンが 1 つでも健全なら健全なので、正確な書き方です |
| それ以外 (2 つ以上のプールがあり、どれかの `minimum_origins` が 2 以上) | `default_pools` の最初のプールだけを使い、1 つの場合と同じく書く。「プールごとに k 個、プールの間は OR」は、ロールがコンポーネントしかメンバーに持てないので書けません。ほかのプールの冗長性を数えないので、稼働率は低めに出ます。`// note:` に残す |

- ロードバランサーの `enabled` が偽なら、ロールは作らず、`// note:` に残します。文書は "disabling your load balancer prevents traffic from going to any associated endpoint or fallback pools" と書きます。
- `region_pools`、`pop_pools`、`country_pools` は、一部の利用者だけに効くので数えません。空でなければ `// note:` に残します。

### プロキシするレコード

- **同じホスト名のレコードは、1 つのロールにします。** 文書は、1 つのホスト名に複数の A/AAAA レコードを置いて単純な振り分けにできると書きます ("You can have more than one A/AAAA record per hostname, which is a way some domains do simple load balancing")。健全かどうかを見て振り分けるとは書いていないので、`needs` はメンバーの数です。どれかが止まれば一部の要求が失敗するとみなします。ロールの `terraform` は、そのホスト名の最初のレコードのアドレスで、残りのレコードは `// note:` に残します。
- **ロードバランサーと同じホスト名のレコードは、ロールを作りません。** 文書は "LB record takes precedence because it is as specific as the DNS record" と書きます ([DNS records](https://developers.cloudflare.com/load-balancing/load-balancers/dns-records/))。`// note:` に残します。ワイルドカードの優先は扱いません。

### C2 の食い違いの検査

T1 と同じく、`terraform` を持つ宣言を比べます。

- **ゾーン:** 型の組 (`BusinessProxy`、`EnterpriseProxy`、素の `Component`) を `DriftKind` で比べます。
- **ロール:** `needs` と、メンバーの集合を比べます。メンバーは、state の宣言ならアドレスで、外部のコンポーネントなら `address` で比べます。
- **ロールの `requires`:** 生成したエッジのロールが含まれることだけを比べます。利用者が足した `requires` は比べません。
- 外部のオリジンのコンポーネントとエッジのロールは `terraform` を持たず、それ自身は比べません。
- **プロキシをやめたレコードと、無効にしたロードバランサーは `DriftKind` です。** T2 は、モデルが `terraform` に書いたリソースを state が宣言として作らなくなっても、診断を出さないと決めました ([T2 の食い違いの検査](./terraform.md#t2-の食い違いの検査))。プロキシをやめたレコードや無効にしたロードバランサーでその規則のままだと、モデルは Cloudflare を通って届くと言い続け、`drift` は黙ります。`cloudflare_dns_record` と `cloudflare_load_balancer` に限って、ロールを書いたリソースが state でロールを作らないものなら `DriftKind` を出します。ほかの型の規則は変えません。
- **ロードバランサーの `proxied` は読みません。** プロキシしないロードバランサーも、Cloudflare の DNS が答えを返すので、ゾーンに頼ることは変わりません。生成も `drift` も、`proxied` が偽のロードバランサーをプロキシするものと同じに扱います。オリジンが利用者から直接見えるかどうかは、侵害耐性の S2c で扱います。S2c は `proxied` を読み、プロキシしないロードバランサーをゾーンの `forwardsTo` に入れません ([compromise.md](./compromise.md#s2c-の生成))。

### C2 の例

<!-- constrained-by ./terraform.md#入口と転送先 -->

[edge.tf](../prototype/terraform/edge.tf) は、[gshop.tf](../prototype/terraform/gshop.tf) の GCP の構成の前に Cloudflare を置きます。[make_edge_state.py](../prototype/terraform/make_edge_state.py) が、両方を 1 つの state ([edge.tfstate.json](../prototype/terraform/edge.tfstate.json)) にします。

生成は、GCP の宣言 ([samples/terraform-gcp/generated.infra](../samples/terraform-gcp/generated.infra) と同じ) の `GlobalForwardingRuleApp` に `fulfils: [CfLoadBalancerWww, CfDnsRecordApi]` を加え、`import` の行と宣言を足します。期待する出力の全体は [edge.expected.infra](../prototype/terraform/edge.expected.infra) です。Cloudflare の部分は次のとおりです。

```ts
import { BusinessProxy } from "cloudflare"

const CfZoneShop: BusinessProxy = { label: "cloudflare_zone.shop", scope: "global", attaches: [Internet], forwardsTo: [CfLoadBalancerWww, CfDnsRecordApi], fulfils: [CfZoneShopEdge], terraform: "cloudflare_zone.shop" }
const CfZoneShopEdge: Role = { label: "cloudflare_zone.shop (edge)", needs: 1 }
const CfLoadBalancerWww: Role = { label: "cloudflare_load_balancer.www", needs: 1, requires: [CfZoneShopEdge], terraform: "cloudflare_load_balancer.www" }
const CfDnsRecordApi: Role = { label: "cloudflare_dns_record.api", needs: 1, requires: [CfZoneShopEdge], terraform: "cloudflare_dns_record.api" }
const CfOriginShopAlb123ApNortheast1ElbAmazonawsCom: Component = { label: "shop-alb-123.ap-northeast-1.elb.amazonaws.com", type: "origin", scope: "external", attaches: [Internet], fulfils: [CfLoadBalancerWww], address: "shop-alb-123.ap-northeast-1.elb.amazonaws.com" }

// note: cloudflare_load_balancer_pool.aws: origin shop-alb-123.ap-northeast-1.elb.amazonaws.com is no resource of the state; CfOriginShopAlb123ApNortheast1ElbAmazonawsCom stands for it
// not modeled: cloudflare_dns_record.mail (cloudflare_dns_record)
```

- `CfZoneShop` の `forwardsTo` は、侵害耐性の S2c が足します ([compromise.md](./compromise.md#s2c-の生成))。可用性の検査は読みません。
- `www` は 2 つのプールを使い、どちらも監視があり `minimum_origins` が 1 なので、メンバーは 2 つのオリジンの和集合です。プール `aws` の無効なオリジン `203.0.113.99` は、メンバーになりません。
- 手で書いた `intent.infra` ([edge.intent.infra](../prototype/terraform/edge.intent.infra)) で、サービス `Www` は `CfLoadBalancerWww`、`Api` は `CfDnsRecordApi` を `requires` します。今のコードで確かめた最小カットセットは次のとおりです。オリジンを 2 つのクラウドに分けても、Cloudflare のゾーンは単一障害点として残ります。

| サービス | 最小カットセット |
|---|---|
| `Www` | {CfZoneShop}、{AsiaNortheast1, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom}、{CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, GlobalForwardingRuleApp}、{AsiaNortheast1A, AsiaNortheast1B, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom}、{AsiaNortheast1A, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, InstanceAppB}、{AsiaNortheast1B, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, InstanceAppA}、{CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, InstanceAppA, InstanceAppB} |
| `Api` | {AsiaNortheast1}、{CfZoneShop}、{GlobalForwardingRuleApp}、{AsiaNortheast1A, AsiaNortheast1B}、{AsiaNortheast1A, InstanceAppB}、{AsiaNortheast1B, InstanceAppA}、{InstanceAppA, InstanceAppB} |

GCP の転送ルール `GlobalForwardingRuleApp` は、P21 から転送先のバックエンドサービスに依存します ([terraform.md の入口と転送先](./terraform.md#入口と転送先))。このため、2 つのインスタンス `InstanceAppA` と `InstanceAppB` を両方失う組 (ゾーン、リージョン、インスタンスの組み合わせ) も、GCP 側のオリジンを止めます。それまでは、転送ルールだけが GCP 側の単一障害点に見えていました。

drift は、state を次のように書き換えて確かめます。

| state の書き換え | 診断 |
|---|---|
| ゾーンの `plan.legacy_id` を `pro` にする | `DriftKind` 1 つ |
| プール `gcp` の `enabled` を偽にする | `DriftMismatch` 1 つ (`CfLoadBalancerWww` のメンバー) |
| プール `aws` のオリジン `alb` のアドレスを変える | `DriftMismatch` 1 つ (`CfLoadBalancerWww` のメンバー) |
| プール `gcp` の `monitor` を消す | `DriftMismatch` 1 つ (`CfLoadBalancerWww` のメンバー。最初のプール `gcp` だけを使い、`needs` はそのオリジンの数 1 のまま) |
| レコード `api` の `proxied` を偽にする | `DriftKind` 1 つ |
| `cloudflare_load_balancer.www` を消す | `DriftMissing` 1 つ |
| `cloudflare_load_balancer.www` の `enabled` を偽にする | `DriftKind` 1 つ |
| 外部のオリジンの `label` を書き換える (モデル側) | 診断なし |

### C2 で解釈した点

<!-- constrained-by #c2-terraform-からの生成 -->
<!-- constrained-by ./terraform.md#t3-で解釈した点 -->

この文書が定めていなかった点を、C2 の実装で次のように読みました。迷ったところは、証明できるものが少ない読みにしました。T1 から T3 の解釈は、ここに書かない限り、そのままです。生成は [edge.expected.infra](../prototype/terraform/edge.expected.infra) と 1 バイトも違わず、直した所はありません。「C2 の食い違いの検査」の表の 8 つの書き換えは、実装で動かして、診断の数と宣言も書いたとおりになりました。「C2 の例」の最小カットセットも、サンプルで同じになりました。

**生成の出力**

- 宣言の順は、AWS と Google Cloud の宣言のあとに、ゾーン (すぐ後にそのエッジ)、ロードバランサー、レコード、R2 です。同じ型の中は state の順です。state にないオリジンのコンポーネントは、ファイルの最後に、見つけた順に書きます。
- Cloudflare の `// note:` は、AWS と Google Cloud の note のあと (後ろに回す note のさらにあと) です。期待する出力がこの順です。
- `// not modeled:` には、対応表にない型のリソースに加えて、プロキシしない DNS レコード (`proxied` が真でないか、型が `A`、`AAAA`、`CNAME` でないもの) を、state の順に並べます。ロードバランサーに名前を譲ったレコードと、同じホスト名の 2 つ目からのレコードは、`// note:` にだけ書きます。ロールに数えているか、数えない理由があるからです。
- `cloudflare` の組み込みの型の名前は、state に `cloudflare_` のリソースがあるときだけ、使い切ったものとして扱います。T3 の `gcp` と同じ理由です。
- 名前は、モジュールの名前のあとに `Cf` を置き、型から `cloudflare_` を除いて作ります。エッジは、ゾーンの宣言の名前に `Edge` を付けた名前で、`label` はゾーンのアドレスに ` (edge)` を付けたものです。Multi-AZ の RDS のメンバーと同じ書き方です。
- `plan.legacy_id` のないゾーンは、SLA を主張しない側の `Component` (`type: "cdn"`) にし、`// note:` に残します。
- R2 のバケットは、対応表のとおり `scope: "global"` だけを書きます。

**オリジンの解決**

- アドレスは、末尾の `.` を 1 つ除いて小文字にした形で比べます。外部のオリジンの `label` と `address` も、この形で書きます。
- 一致は、宣言で数えます。Elastic IP は、関連付けたインスタンスの宣言です。関連付けたインスタンスの `public_ip` も同じアドレスになるので、リソースで数えると、どのインスタンスの Elastic IP も「2 つ以上が一致する」になるからです。
- 関連付けがないか、関連付けたインスタンスが state にない Elastic IP は、宣言のない一致です。それだけが一致すれば、外部のコンポーネントにして、`// note:` に理由を書きます。ほかの一致と合わせて 2 つ以上なら、どれも選びません。
- どれも選ばないときの `// note:` は、一致したリソースをすべて並べます。
- 外部のコンポーネントは、アドレスごとに 1 つです。`// note:` は、そのアドレスを最初に見つけたプールかレコードについて 1 つだけ書きます。2 つ目からのロールは、`fulfils` に足すだけです。
- 同じロールの 2 つのオリジンが同じ宣言になれば、メンバーは 1 つです。

**ロードバランサー**

- 使うプールは、`default_pools` の順、そのあと `fallback_pool` です。「`default_pools` の最初のプール」は、使うプールの最初のもの、つまり無効でない最初の `default_pools` です。`default_pools` がすべて無効なら、`fallback_pool` です。
- 監視のないプールがあるときの `needs` は、使うオリジンのうち、違う宣言になるものの数です。同じ宣言になる 2 つを 2 と数えると、メンバーが足りないロールになるからです。
- `minimum_origins` がないか 1 より小さいプールは、provider の既定の 1 とします。
- `weight` は、T1 の「数値は整数だけ読む」に従い、整数の 0 だけを 0 と読みます。`0.0` のような小数は読まず、0 でないとみなします。
- 使うプールが 1 つもなければ、メンバーのないロール (`needs: 1`) を書き、`// note:` に残します。`check` の診断が気づかせます。
- `region_pools`、`pop_pools`、`country_pools` は、空でないオブジェクトのとき、属性ごとに 1 つの `// note:` を書きます。
- ゾーンが state にないロードバランサーとレコードは、`requires` を書かず、参照の `// note:` (T3 と同じ形) を残します。

**プロキシするレコード**

- 同じホスト名は、同じ `zone_id` で、`name` を比べる形にして等しいものです。相対の名前は補いません。provider は完全な名前を state に書きます。
- ロードバランサーの優先は、ロードバランサーの `enabled` によらず、文字どおり同じホスト名のレコードにロールを作りません。無効なロードバランサーのときにレコードが使われるかは、引用した文書から読み切れませんでした。
- `content` のないレコードは、メンバーにせず、`// note:` に残します。

**食い違いの検査**

- **ゾーンの型:** T3 の型の組の規則を、既定が組み込みの型でない組に広げました。組は `BusinessProxy` と `EnterpriseProxy` で、既定は根の `Component` です。どちらも継がない宣言は、state のプランが型を持たない (Business でも Enterprise でもない) ときだけ合っています。メッセージの形は T3 と同じです。
- **`needs` とメンバー:** Cloudflare のロールについてだけ比べます。T1 のターゲットグループと T3 のバックエンドサービスの `needs` は、これまでどおり比べません。
- **メンバーの比べ方:** `terraform` を持つメンバーはそのアドレス、持たずに `address` を持つメンバーは比べる形にした `address` です。どちらも持たないメンバーは、手で足したものとして比べません。T1 と同じく、モデルが書いて state にないアドレス (それ自身が `DriftMissing`) と、state にあってどの宣言も書かないリソース (それ自身が `DriftUnmodeled`) は除いて比べます。モデルのメンバーを state にないために除いたロールでは、state が作る外部のオリジンが多いことも食い違いにしません。消えたリソースのアドレスは state から分からず、state はそのアドレスのオリジンを外部のコンポーネントにするからです。そうしないと、例の `GlobalForwardingRuleApp` を消す書き換えは、`DriftMissing` に `CfLoadBalancerWww` と `CfDnsRecordApi` の `DriftMismatch` が重なって 3 つになります。
- **`requires`:** エッジのロールは `terraform` を持たないので、メンバーで照らします。モデルのロールが `requires` するロールのどれかに、`terraform` がそのゾーンのアドレスのメンバーがあれば、エッジを含むとします。`soft(...)` の `requires` は数えません。ゾーンが止まってもロールを止めないので、生成したエッジの意味を持たないからです。
- **プロキシをやめたレコード:** `DriftKind` は、モデルが `Role` で書き、state にそのレコードがあり、そのレコードからロールができないときに出します。プロキシをやめたときのほか、同じホスト名の 2 つ目になったときと、ロードバランサーに名前を譲ったときも同じです。
- **無効にしたロードバランサー:** 実装の当初は、文書の規則が `cloudflare_dns_record` だけを変えていたので、T2 のまま診断を出しませんでした。モデルが止まったロードバランサーを動いていると言い続けるので、マージの前にレコードと同じ `DriftKind` に直しました。
- メッセージは、`needs: model 2, state 1`、`members: model [...], state [...]` (外部のオリジンは `origin` を前に付けたアドレス)、`requires: model has no edge of ...` の形です。
- `bounds:` の行は変えていません。行を変えると、AWS と Google Cloud の `drift` の出力が変わるためです。

**サンプルとテスト**

- [samples/terraform-edge](../samples/terraform-edge/) は、`generated.infra` (生成の出力、`edge.expected.infra` と同じ) と `intent.infra` の 2 つで 1 つのモデルです。`intent.infra` は [edge.intent.infra](../prototype/terraform/edge.intent.infra) で、先頭のコメントの state の名前だけを `edge.tfstate.json` に直しました。`check` はエラーも警告もなく通ります。`--basis sla` では、C1 の `PerfectSla` が `CfZoneShop` に出ます。
- 表の 8 つの書き換えと、監視のないプール、プールが 1 つ、`minimum_origins` が 2 以上、無効なロードバランサー、`region_pools`、同じ名前のレコード、ロードバランサーとレコード、どれも選ばないオリジン、属性ごとのオリジンの解決を、テストが確かめます。

## 範囲に入れないもの

- Cloudflare Tunnel (`cloudflare_zero_trust_tunnel_cloudflared`)。`cloudflared` を動かすホストは state にありません。後の段にします。
- Workers、Pages、Spectrum、Magic Transit。
- エッジのデータセンター単位の故障と、地域ごとの振り分け。
- ワイルドカードのレコードとロードバランサーの優先。
- WAF、レート制限など、セキュリティの設定。

## 段階

1. **C1 (実装済み):** 組み込みモジュール `cloudflare` と、警告 `PerfectSla`。
2. **C2 (実装済み):** Terraform からの生成、項目 `address`、食い違いの検査。[C2 で解釈した点](#c2-で解釈した点) を見る。
3. **侵害耐性 (S2c、実装済み):** ゾーンからオリジンへの中継と、Cloudflare の IP の範囲を許すオリジンの規則。設計は [compromise.md](./compromise.md#s2c-cloudflare-からの生成)。
