# 型と組み込みプリセット

<!-- constrained-by ./design.md#slaslo見積もりの区別 -->
<!-- constrained-by ./language-reference.md#稼働確率の決まり方 -->

この文書は、ノードの値の定義をまとめて型として名前を付け、複数のノードから参照する仕組みを定めます。あわせて、AWS と GCP の代表的なサービスの値をプリセットとして同梱する方針を定めます。

## 目的

同じ種類のサービスを使う部品は、同じ契約値を持ちます。いまは部品ごとに `sla: 99.95` を書き写すので、改定に追従するときに漏れが出ます。値の出典もモデルに残りません。

- 値の定義を `interface` として 1 か所に書き、宣言の型注釈 `: X` で参照します。
- ベンダーが公表する値は、組み込みモジュール `aws`、`gcp`、`cloudflare` の `interface` として同梱します。モデルは `import { RdsMultiAz } from "aws"` と書いて参照します。
- `interface` には出典 (`source`) と確認日 (`asOf`) を書けます。組み込みの `interface` では必須です。

## 言語への追加

### `interface`

```text
interface SmallVm extends Component {
  label = "社内標準の VM"
  type = "vm"
  sla = 99.5
  mtbf = 720h
  mttr = 45m
  source = "社内運用記録 2026 上期"
  asOf = "2026-07-01"
}
```

- 形は TypeScript の `interface X extends Y { ... }` です。規則の全体は [language-reference.md](./language-reference.md#interface) にあります。
- `extends` は必須で、値は組み込みの型 (`Domain`、`Component`、`Role` など) か、別の `interface` です。宣言できるノードの種類は、`extends` をたどった先の根の型で決まります。
- 書ける項目は、根の型が持つ項目に、`source` と `asOf` を足したものです。根の型にない項目は `UnknownClause` です。
- `name = value` は既定値で、宣言で上書きできます。`name: constraint` は制約です。組み込みのプリセットが持つ制約は、[次の節](#プリセットが持つ制約) の 4 種類です。
- `source` は文字列です。`asOf` は `"2026-12-03"` の形の日付の文字列です。どちらも検査は読みません。
- `interface` はノードではありません。基本事象にならず、構造関数にも、`OrphanComponent` などの検査にも現れません。
- `interface` の Id は、他の宣言と同じ名前空間にあります。

### 型注釈

```text
import { RdsSingleAz, RdsMultiAz } from "aws"

const Db1: RdsSingleAz = { label: "RDS (1a)", mtbf: 2000h, mttr: 1h }
const Database: RdsMultiAz = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s }
```

- 型注釈は `const` の必須の部分です。値は、同じモデルの `interface` の Id か、`import` した型の名前です。
- 宣言の項目は、型の既定値に宣言自身の項目を重ねたものになります。両方にある項目は宣言の値を使います。
- 型の根の種類が違えば、書ける項目も違います。`Role` の型を付けた宣言に `in` を書くと `UnknownClause` です。名前がなければ `UnknownReference` です。`import` していない型の名前も `UnknownReference` です。
- 型から受け継いだ値が型に合わないなどの誤りは、型注釈の位置で報告します。
- `interface` の継承は 1 つの親だけです。循環は `ExtendsCycle` です。

### `import` と組み込みモジュール

- `import { A, B } from "<module>"` は、組み込みモジュールの型を名前で取り込みます。組み込みモジュールは `aws`、`gcp`、`cloudflare` です (`cloudflare` は [cloudflare.md](./cloudflare.md#c1-組み込みモジュール-cloudflare) で加えました)。それ以外の名前は `UnknownModule` です。
- 組み込みモジュールは `presets/<module>.infra` に置き、バイナリに埋め込みます。診断のパスは `<builtin>/<module>.infra` です。
- 組み込みモジュールが持てるのは `module` と `export interface` だけです。その名前は `import` した名前でだけ参照でき、`import` しない名前はモデルの名前空間に入りません。
- `import` のないモデルは組み込みモジュールを読みません。取り込んだ名前が別の宣言や型と重なると `NameOverlap` です。
- 利用者が書いたファイルを `import` で読む仕組みは [import.md](./import.md) にあります (P12 で入りました)。`export interface` を持つファイルはライブラリで、`import { A } from "./lib/x.infra"` で読みます。`export` のない `interface` は、ディレクトリにまとめて読み込むモデルの 1 ファイル (`types.infra` など) に置けば、今までどおり `import` なしで参照できます。

## プリセットに入れる値

<!-- constrained-by ./design.md#slaslo見積もりの区別 -->

プリセットに入れるのは、ベンダーが SLA の文書で約束している値と、`type` と、SLA が対象とする構成の形を表す制約です。

| 項目 | 入れるか | 理由 |
|---|---|---|
| `sla` | 入れる | SLA の文書に月間稼働率として書かれている |
| `type` | 制約として入れる | 種別の名前で、計算は読まない。宣言で別の種別を書く取り違えを止める |
| `source`、`asOf` | 必ず入れる | 改定に追従するための出典と確認日 |
| `estimate`、`mtbf`、`mttr` | 入れない | ベンダーは公表していない。推測で埋めると、根拠のない数値が判定に混ざる |
| `switchover`、`needs` | 入れない | 構成で決まる値で、契約値ではない。フェイルオーバー時間の「典型値」も保証ではない |
| `in`、`mode`、`partOf` の制約 | 入れる | SLA が対象とする構成の形。値ではなく、使い方の誤りを止める制約として持つ (次の節) |
| `sla` を持たない型 | `Network` と、置き場所の制約が実在する誤りを止める部品だけ | [SLA のないネットワークの型](#sla-のないネットワークの型) |

### プリセットが持つ制約

<!-- constrained-by ./ts-syntax.md#interface -->

プリセットは、SLA が約束する構成の形を制約として持ちます。宣言がこの形から外れると、計算の前にエラーになります。

| 制約 | 付けるプリセット | 止める誤り |
|---|---|---|
| `type: "..."` | 部品と回線のプリセットすべて。`Network` は `type` を持たない | `Ec2Instance` に `type: "rdbms"` と書くような、種別の取り違え |
| `in: Zone` | 1 つのゾーンで動く部品: `Ec2Instance`、`ElbSingleAz`、`RdsSingleAz`、`AuroraSingleAz`、`ElastiCacheSingleAz`、`S3ExpressOneZone`、`S3OneZoneIa`、`EcsTask`、`GceInstance`、`GceMemoryOptimizedInstance`、`GcsRapidZonal`、`GkeZonalControlPlane`、`MemorystoreClusterSingleZone`。ネットワーク: aws の `Subnet` | ゾーン単位の部品をリージョンに置き、ゾーン障害を見落とす |
| `in: Region` | リージョン単位の部品: `DynamoDb`、`ElastiCacheServerless`、`S3Standard`、`S3StandardIa`、`Lambda`、`ApiGateway`、`Sqs`、`Sns`、`EksControlPlane`、`EksProvisionedControlPlane`、`SpannerRegional`、`GcsStandardRegional`、`GcsColdRegional`、`CloudRun`、`CloudRunGpuZonalRedundancy`、`CloudFunctions`、`FirestoreRegional`、`CloudNat`。ネットワーク: aws の `Vpc`、`InternetGateway`、`TransitGateway`、`TransitGatewayMultiAz`、`SiteToSiteVpn`、gcp の `Subnetwork`、`HaVpn`、`ClassicVpn` | リージョン単位の部品をゾーンに置き、1 ゾーンの障害で止まると誤って判定する |
| `mode: "failover"` | 書き込み先が 1 つで、待機系へ切り替わるロール: `RdsMultiAz`、`AuroraMultiAz`、`CloudSqlEnterpriseHa` | フェイルオーバーの構成を、全員が同時に動く冗長として計算する。宣言で `mode` を省くと `"failover"` になる |
| `partOf: <型>` | aws の `Subnet` (`Vpc`)、gcp の `Subnetwork` (`VpcNetwork`) | サブネットの親に、別の種類のネットワークを書く誤り。VPC と書いたつもりの `Network` が、名前の違いで止まる |

次のプリセットには、置き場所の制約を付けていません。

- グローバルな部品 (`Route53HostedZone`、`CloudDns`、`CloudFront`、`CloudLoadBalancing`、`CloudLoadBalancingStandardTier`、`PubSub`) と、複数リージョンの部品 (`GcsStandardMultiRegion`、`GcsColdMultiRegion`)。ゾーンにもリージョンにも当てはまらないため。
- 置き場所が構成で決まる部品 (`CloudRunGpu`、`MemorystoreRedisStandard`)。前者はゾーン冗長のない GPU サービスで、後者は別ゾーンにレプリカを持つインスタンスで、どちらの型とも決めきれないため。
- `DirectConnect` の置き場所。専用接続は Direct Connect のロケーションにあり、ロケーションはモデルが自分のドメインとして宣言するため。
- gcp の `VpcNetwork`。グローバルだが、制約は項目が「ない」ことを求められず、`in` を禁じられないため。型だけを持ち、`Subnetwork` の `partOf` の行き先として働く。
- `NatGateway` の置き場所。SLA の文面は「each NAT Gateway」だけで、ゾーン単位とは限らないため。
- `CloudSqlEnterprisePlusHa` の `mode`。SLA の対象に、フェイルオーバーしない読み取りプールが含まれるため。
- `ElastiCacheMultiAz` と `MemorystoreClusterMultiZone` の `mode`。シャードごとに主系を持つクラスター構成を含み、書き込み先が 1 つとは限らないため。
- 複数ゾーンのロール (`Ec2MultiAz` など) の「`mode` を持たない」こと。今の制約は「値がこれと等しい」しか書けず、項目がないことを求められないため。

制約ごとの根拠 (SLA の文面の語か、製品の定義か) は [SOURCES.md](../presets/SOURCES.md#4-constraints) にあります。この制約を足したとき、どのサンプルも制約に反しませんでした。

### 値の確かめ方

- 値は記憶から書きません。各サービスの SLA ページを取得し、その URL を `source` に、取得した日を `asOf` に書きます。
- ページで値を確かめられなかったサービスは、プリセットに入れません。ただし、SLA を公表していないことをページで確かめ、制約が実在する誤りを止めるネットワークの型は、`sla` なしで入れます ([SLA のないネットワークの型](#sla-のないネットワークの型))。
- SLA が構成や階層で変わるサービスは、構成ごとに別の `interface` にします。例: ストレージクラス、エディション、単一ゾーンと複数ゾーン。

### 適用単位と `extends`

SLA がどの単位の稼働を約束しているかで、`extends` の先を決めます。

- 1 つのリソースに対する SLA (単一インスタンス、単一 AZ のデータベースなど) は `extends Component` にします。
- 複数ゾーンにまたがる構成全体に対する SLA (Multi-AZ のデータベース、複数ゾーンに置いたインスタンス群など) は `extends Role` にします。その構成を表すロールの `sla` に当たります。ラベルに構成を書きます。
- ゾーンやリージョンについて公表された SLA はないので、`extends Domain` の組み込みの `interface` はありません。
- 2 つのネットワークをつなぐ 1 つの接続、ゲートウェイ、専用接続に対する SLA は `extends Link` にします。ページが測る単位が 1 つのリソースであるものだけです。VPN トンネルや専用接続の組み合わせ全体 (冗長構成) に対する SLA は、`Link` に載せられません ([冗長構成に対する SLA](#冗長構成に対する-sla))。
- 2 つのネットワークの間にある 1 つのゲートウェイ (Transit Gateway など) に対する SLA は、`extends Component` にします。経路表のホップになれるのは、コンポーネントと回線だけだからです。

複数ゾーン構成の SLA を `Component` に付けると、`--basis sla` でその部品がゾーンの故障を吸収し、ゾーンの判定が `VacuousUnderSla` になります。`extends Role` にしておけば、型が `Role` なので、`Component` の項目の `in` や `fulfils` を書いた時点で `UnknownClause` になり、この取り違えを止められます。

### 既定の基底での振る舞い

組み込みの `interface` には `estimate` も `mtbf` もありません。その型の既定値だけを持つ部品は、既定の `--basis estimate` で確率を持たず、その部品を台に含む稼働率と SLO の判定は `not decided` になります。`sla` を見積もりの代わりに使うことはしません。数値の欠けを埋めない方針 ([language-reference.md](./language-reference.md#稼働確率の決まり方)) と同じです。

見積もりで計算するには、宣言で `estimate` か `mtbf` と `mttr` を書き足します。

```text
const Db1: RdsSingleAz = { label: "RDS (1a)", mtbf: 2000h, mttr: 1h }
```

`--basis sla` では、型の既定値だけで計算できます。

### サンプルでの結果

`samples/presets/checkout-aws.infra` は、`samples/checkout/checkout-fixed.infra` の契約値を `aws` のプリセットに置き換えたモデルです。見積もりの値は元のまま、宣言に書いています。

| 基底 | 稼働率 | SLO 99.9% | `survives(Checkout, LoseAz1)` | `tolerates(Checkout, 1).over("zone")` |
|---|---|---|---|---|
| `estimate` | 99.93809% | met | met | met |
| `sla` | 99.88644% | unmet | not decided (`VacuousUnderSla`) | not decided (`VacuousUnderSla`) |

`estimate` 基底の値は、元のモデルと同じです。NAT ゲートウェイの `estimate` を消すと、稼働率と SLO は `not decided (no figure for NatA, NatB)` になります。

`samples/network/shop-network-aws.infra` は、`samples/network/shop-network-split.infra` を `aws` のネットワークの型で書き直したモデルです。VPC は型の名前と重なるので `ShopVpc` にしました。

| 基底 | 違い |
|---|---|
| `estimate` | `check`、`avail`、`cuts`、`impact`、`paths` の出力が、`ShopVpc` を `Vpc` に読み替えれば 1 バイトも違いません (`check` と `paths` は `--basis` を取りません)。`verify` はソースの行番号だけが違います。判定は `slo Shop met; survives(Shop, LoseAz1) met; survives(LedgerA, LoseTY2) met; survives(LedgerA, LoseDx) unmet; tolerates(LedgerA, 1) unmet; tolerates(UserIn, 1) unmet` のままです。 |
| `sla` | `Dx1` と `Dx2` が 95.00000%、`NatA` と `NatB` が 99.9% の figure を持ち、「figure がない」の一覧から消えます。`Dx1` と `Dx2` の `sla` は、拠点 `TY2` と `OS1` を吸収するので、最小カットセット `{Dx1, OS1}`、`{Dx2, TY2}`、`{OS1, TY2}` がなくなります。`survives(LedgerA, LoseTY2)` は met から、`tolerates(LedgerA, 1)` は unmet から、`not decided (VacuousUnderSla)` に変わります。型を付けない版は、専用線に figure がなく、拠点を吸収しません。`survives(Shop, LoseAz1)` も met から `not decided (VacuousUnderSla: Az1 absorbed by NatA)` に変わります。これは 2 段目の `aws.NatGateway` の figure (99.9) が、置かれたゾーンを吸収するためで、今回の型の効果ではありません。判定は 3 つ変わります。 |

どちらのサンプルでも、サブネットを通る接続の稼働率は `--basis sla` では `not decided` のままです。サブネットは `sla` を持たず、置かれたゾーンに figure がないからです。

## ネットワークのプリセット

<!-- constrained-by ./network.md#段階 -->

段階 N2 で、`aws` と `gcp` にネットワークの型を足しました ([network.md](./network.md#段階))。値は 2026-12-04 に取得し、`scripts/check-network-preset-sources.py` が引用文と、プリセットのファイルが書いた値の一致を確かめます。

| 型 | 根 | 値 | 制約 |
|---|---|---|---|
| aws `Vpc` | `Network` | なし | `in: Region` |
| aws `Subnet` | `Network` | なし | `in: Zone`、`partOf: Vpc` |
| aws `InternetGateway` | `Component` | なし | `type: "igw"`、`in: Region` |
| aws `TransitGateway` | `Component` | 99.9 | `type: "tgw"`、`in: Region` |
| aws `TransitGatewayMultiAz` | `Component` | 99.99 | `type: "tgw"`、`in: Region` |
| aws `SiteToSiteVpn` | `Link` | 99.95 | `type: "vpn"`、`in: Region` |
| aws `DirectConnect` | `Link` | 95.0 | `type: "directconnect"` |
| gcp `VpcNetwork` | `Network` | なし | なし |
| gcp `Subnetwork` | `Network` | なし | `in: Region`、`partOf: VpcNetwork` |
| gcp `HaVpn` | `Link` | 99.99 | `type: "vpn"`、`in: Region` |
| gcp `ClassicVpn` | `Link` | 99.9 | `type: "vpn"`、`in: Region` |

gcp の `CloudNat` は 2 段目からあります。根拠 (引用文と URL)、入れなかったもの、判断は [SOURCES.md](../presets/SOURCES.md) の 1、2、3、4 にあります。

### SLA のないネットワークの型

AWS も Google も、VPC、サブネット、インターネットゲートウェイ、VPC ネットワークの SLA を公表していません (AWS の VPC の SLA のページは NAT ゲートウェイだけを扱います)。それでも `aws.Vpc`、`aws.Subnet`、`gcp.VpcNetwork`、`gcp.Subnetwork` は入れます。理由は 2 つです。

- 数値を持たない `Network` は、基本事象になりません ([network.md](./network.md#言語への追加))。値を埋めずに型の名前と制約だけが残るので、「推測で埋めると根拠のない数値が判定に混ざる」という上の方針に反しません。
- 置き場所の制約が、実在する誤りを止めます。AWS のサブネットは 1 つのゾーン、GCP のサブネットは 1 つのリージョンにあります。AWS のサブネットをリージョンに置くと、サブネットの停止がゾーンの停止にならず、ゾーン障害を見落とします。GCP のサブネットをゾーンに置くと、別ゾーンのインスタンスが使えるサブネットを、1 つのゾーンの故障で止めます。サブネットの親は、型の名前で VPC に限ります。

この方針は、これまでの「SLA のないものは入れない」を、`Network` について改めたものです。`aws.InternetGateway` は `Component` で、同じ理由 (VPC のコンポーネントで、リージョンにある) から値なしで入れましたが、`Component` は数値がなければ `not decided` になります。その宣言が `estimate` か `mtbf` と `mttr` を足したときだけ、判定が決まります。

数値を持たない `Network` は、`--basis sla` でも自分のドメインとともに止まります。ゾーンやリージョンには `sla` を書けないので、サブネットを通る接続の稼働率は、`--basis sla` では `not decided (no figure for Az1, ...)` になります。型を付けない書き方でも同じです ([samples/network/shop-network-aws.infra](../samples/network/shop-network-aws.infra))。

### 冗長構成に対する SLA

次の SLA は、1 つのリソースではなく、お客様が複数の回線やトンネルを並べた構成全体に対する約束です。言語には、リンクの集合に対する SLA を書く場所がありません (`Flow` に `sla` はなく、ロールのメンバーはコンポーネントです)。仕組みは作らず、型にしていません。

- Direct Connect の Multi-Site Redundant (99.99) と Multi-Site Non-Redundant (99.9)。2 つ以上のロケーションにまたがる接続の組 (Deployment) の稼働率で、条件にサポートの契約と構成の審査があります。
- Cloud Interconnect の本番用 (99.99) と非重要用 (99.9)。Dedicated Interconnect の 1 本、または 1 つのエッジ可用性ドメインの中の複数本は、「No SLA」です。
- 「HA VPN を Cloud Interconnect の上だけで使う非重要用」(99.9)。値を決めるのは、土台の Interconnect の構成です。

`aws.DirectConnect` は、ページが 1 つのリソースを測る行 (Single Connection SLA、95.0) だけを持ちます。`gcp.HaVpn` は、ページが測る 1 つの HA VPN ゲートウェイ (両方のインターフェースにトンネルがあるもの) の 99.99 を持ちます。2 本のトンネルを別の `Link` として 99.99 ずつ置くと、二重に数えます。1 つのゲートウェイは 1 つの `HaVpn` です。

### ユーザーが決めること

- **リンクの集合に対する SLA を書く言語の変更。** たとえば、`Link` を束ねる型 (`Role` に回線を入れる、`Flow` に `sla` を書く、`Deployment` を新しく作る) です。決まるまでは、冗長構成の値はモデルに書くか、書かないかです。Direct Connect を 2 本の `DirectConnect` (95.0 ずつ、ほかの事象と共有しない) で書くと、`--basis sla` の値は 99.75% です。ベンダーの約束 99.9 や 99.99 とは別の数で、構成の条件を満たすことも確かめません。
- **`import` の別名 (T3 で決めました)。** `aws.Subnet` と `gcp.Subnet` が同じ名前で、1 つのモデルで両方を `import` できませんでした。別名の構文は足さず、`gcp.Subnet` を `gcp.Subnetwork` に改めます。組み込みモジュールどうしで型の名前が重ならないことは、テストで確かめます ([terraform.md](./terraform.md#型の名前の衝突))。
- **Transit Gateway の Multi-AZ の置き方。** 99.99 は、アタッチメントを 2 つ以上の AZ に置くという、お客様の構成が条件です。ELB の Multi-AZ は条件をロールにしましたが、Transit Gateway は 1 つのリソースを測り、ホップになれないロールは使えません。そこで `Component` にしました。条件を守るかどうかは、型の名前を選ぶことが表します。
- **Transit Gateway のアタッチメント。** [network.md](./network.md#言語への追加) は、Transit Gateway の経路表を `Network`、アタッチメントを `Link` と書きます。この書き方では、数値のないアタッチメントごとに `not decided` が出るので、プリセットはゲートウェイを 1 つのコンポーネントにして、VPC を `attaches` で付けます。アタッチメントを `Link` にする書き方も、モデルには書けます。
- **Terraform から作る段の対応。** `google_compute_ha_vpn_gateway` と `google_compute_vpn_tunnel` を 1 つの `HaVpn` にまとめる、`aws_dx_connection` と LAG を 1 つの `DirectConnect` にする、という対応は、その段が決めます。
- **非重要用の HA VPN。** `HaVpn` は本番用の行です。非重要用の 99.9 の構成は、宣言に `sla: 99.9` を書きます。

## 同梱しているプリセット

`aws` に 36 件、`gcp` に 37 件、`cloudflare` に 3 件あります。`aws` と `gcp` のネットワークの型を除く値はすべて、2026-12-03 に、ネットワークの型と `cloudflare` の型は 2026-12-04 に、各社の SLA ページから取得した文面で確かめました。`cloudflare` の型は [cloudflare.md](./cloudflare.md#c1-組み込みモジュール-cloudflare) が定めます。一覧は `infracle presets` で見られます。各値の引用文と URL、入れなかったサービスとその理由は [presets/SOURCES.md](../presets/SOURCES.md) にあります。

- 契約がゾーンやリージョンをまたぐ配置を条件にしているものは `extends Role` です。例: EC2 のリージョン単位、ELB、RDS、Aurora、ElastiCache の Multi-AZ、Compute Engine の複数ゾーン、Cloud SQL の HA、DynamoDB のグローバルテーブル、Spanner と Firestore のマルチリージョン。
- リージョン単位やプロジェクト単位で測り、ゾーンを条件にしないマネージドサービスは `extends Component` です。例: DynamoDB、S3、Lambda、Cloud Run、Pub/Sub、Cloud Storage、Cloud NAT。これらをゾーンのドメインに `in` で置くと、`--basis sla` でそのゾーンを吸収します。リージョンのドメインに置いてください。
- AWS のページのいくつかは、約束を返金の表でだけ示します。「Less than X%」の最初の行の X を約束の値として読みました。
- GCP の表は「Cloud Regions (excluding Stockholm)」の値です。ストックホルムの値や GovCloud の値は入れていません。
- Route 53 と Cloud DNS は `sla = 100` です。Cloudflare の `BusinessProxy` と `EnterpriseProxy` も同じです。`--basis sla` では故障しない事象になります。そこで `avail`、`impact`、`verify` は `--basis sla` で、検査の対象が依存するこれらの事象ごとに `PerfectSla` の警告を出します ([cloudflare.md](./cloudflare.md#100-の-sla-の警告))。
- ネットワークの型 (上の節) だけが、`extends Link` と `extends Network` を持ちます。
- 入れなかったもの: SLA の対象から外されている構成 (Cloud SQL の単一ゾーン、共有コアなど)、ページに値のない構成 (Memorystore Basic Tier)、旧世代や代表的でないもの (ElastiCache の旧世代 Multi-AZ、Pub/Sub Lite など)。

## CLI

`infracle presets [<module>]` は組み込みの `interface` を一覧します。モジュールを省くとすべてを出します。各行は `<module>.<名前>`、`extends` の先、ラベル、`name = value` の形の既定値、`source`、`asOf` です。

## 検証

- 展開の等価性: 型注釈を使うモデルと、同じ値を直接書いたモデルで、`check`、`avail`、`cuts`、`verify` の出力が両方の基底で一致する。
- 既存のサンプルと照合用の出力が、バイト単位で変わらない。
- ネットワークの型は 1 つずつ、正しい置き場所と親と `type` が 0 件、誤りがちょうど 1 件の診断になる (`crates/infracle-cli/tests/network_presets.rs`)。型のそれぞれの値は、`--basis sla` で接続の稼働率になる。
- すべての組み込みモジュールが、診断なしで読み込める。すべての組み込みの `interface` が `source` と `asOf` を持ち、`asOf` は日付として読める。
- 誤りの例: 未定義の型、`import` していない型の名前、未知のモジュール、モジュールにない名前の `import`、重なった名前、型にない項目、受け継いだ値の型の誤り。それぞれ 1 つの診断になる。
