# 型と組み込みプリセット

<!-- constrained-by ./design.md#slaslo見積もりの区別 -->
<!-- constrained-by ./language-reference.md#稼働確率の決まり方 -->

この文書は、ノードの値の定義をまとめて型として名前を付け、複数のノードから参照する仕組みを定めます。あわせて、AWS と GCP の代表的なサービスの値をプリセットとして同梱する方針を定めます。

## 目的

同じ種類のサービスを使う部品は、同じ契約値を持ちます。いまは部品ごとに `sla: 99.95` を書き写すので、改定に追従するときに漏れが出ます。値の出典もモデルに残りません。

- 値の定義を `interface` として 1 か所に書き、宣言の型注釈 `: X` で参照します。
- ベンダーが公表する値は、組み込みモジュール `aws` と `gcp` の `interface` として同梱します。モデルは `import { RdsMultiAz } from "aws"` と書いて参照します。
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
- `name = value` は既定値で、宣言で上書きできます。`name: constraint` は制約です。組み込みのプリセットが持つ制約は、[次の節](#プリセットが持つ制約) の 3 種類です。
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

- `import { A, B } from "<module>"` は、組み込みモジュールの型を名前で取り込みます。v1 の組み込みモジュールは `aws` と `gcp` です。それ以外の名前は `UnknownModule` です。
- 組み込みモジュールは `presets/<module>.infra` に置き、バイナリに埋め込みます。診断のパスは `<builtin>/<module>.infra` です。
- 組み込みモジュールが持てるのは `module` と `export interface` だけです。その名前は `import` した名前でだけ参照でき、`import` しない名前はモデルの名前空間に入りません。
- `import` のないモデルは組み込みモジュールを読みません。取り込んだ名前が別の宣言や型と重なると `NameOverlap` です。
- 利用者が書いたファイルを `import` で読む仕組みは、v1 に入れません。利用者の `interface` は、ディレクトリにまとめて読み込むモデルの 1 ファイル (`types.infra` など) に置けば、`import` なしで参照できます。モジュール単位の名前空間は [roadmap.md](./roadmap.md#後続の課題) の別の課題です。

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
| `in`、`mode` の制約 | 入れる | SLA が対象とする構成の形。値ではなく、使い方の誤りを止める制約として持つ (次の節) |

### プリセットが持つ制約

<!-- constrained-by ./ts-syntax.md#interface -->

プリセットは、SLA が約束する構成の形を制約として持ちます。宣言がこの形から外れると、計算の前にエラーになります。

| 制約 | 付けるプリセット | 止める誤り |
|---|---|---|
| `type: "..."` | 部品のプリセットすべて | `Ec2Instance` に `type: "rdbms"` と書くような、種別の取り違え |
| `in: Zone` | 1 つのゾーンで動く部品: `Ec2Instance`、`ElbSingleAz`、`RdsSingleAz`、`AuroraSingleAz`、`ElastiCacheSingleAz`、`S3ExpressOneZone`、`S3OneZoneIa`、`EcsTask`、`GceInstance`、`GceMemoryOptimizedInstance`、`GcsRapidZonal`、`GkeZonalControlPlane`、`MemorystoreClusterSingleZone` | ゾーン単位の部品をリージョンに置き、ゾーン障害を見落とす |
| `in: Region` | リージョン単位の部品: `DynamoDb`、`ElastiCacheServerless`、`S3Standard`、`S3StandardIa`、`Lambda`、`ApiGateway`、`Sqs`、`Sns`、`EksControlPlane`、`EksProvisionedControlPlane`、`SpannerRegional`、`GcsStandardRegional`、`GcsColdRegional`、`CloudRun`、`CloudRunGpuZonalRedundancy`、`CloudFunctions`、`FirestoreRegional`、`CloudNat` | リージョン単位の部品をゾーンに置き、1 ゾーンの障害で止まると誤って判定する |
| `mode: "failover"` | 書き込み先が 1 つで、待機系へ切り替わるロール: `RdsMultiAz`、`AuroraMultiAz`、`CloudSqlEnterpriseHa` | フェイルオーバーの構成を、全員が同時に動く冗長として計算する。宣言で `mode` を省くと `"failover"` になる |

次のプリセットには、置き場所の制約を付けていません。

- グローバルな部品 (`Route53HostedZone`、`CloudDns`、`CloudFront`、`CloudLoadBalancing`、`CloudLoadBalancingStandardTier`、`PubSub`) と、複数リージョンの部品 (`GcsStandardMultiRegion`、`GcsColdMultiRegion`)。ゾーンにもリージョンにも当てはまらないため。
- 置き場所が構成で決まる部品 (`CloudRunGpu`、`MemorystoreRedisStandard`)。前者はゾーン冗長のない GPU サービスで、後者は別ゾーンにレプリカを持つインスタンスで、どちらの型とも決めきれないため。
- `NatGateway` の置き場所。SLA の文面は「each NAT Gateway」だけで、ゾーン単位とは限らないため。
- `CloudSqlEnterprisePlusHa` の `mode`。SLA の対象に、フェイルオーバーしない読み取りプールが含まれるため。
- `ElastiCacheMultiAz` と `MemorystoreClusterMultiZone` の `mode`。シャードごとに主系を持つクラスター構成を含み、書き込み先が 1 つとは限らないため。
- 複数ゾーンのロール (`Ec2MultiAz` など) の「`mode` を持たない」こと。今の制約は「値がこれと等しい」しか書けず、項目がないことを求められないため。

制約ごとの根拠 (SLA の文面の語か、製品の定義か) は [SOURCES.md](../presets/SOURCES.md#4-constraints) にあります。この制約を足したとき、どのサンプルも制約に反しませんでした。

### 値の確かめ方

- 値は記憶から書きません。各サービスの SLA ページを取得し、その URL を `source` に、取得した日を `asOf` に書きます。
- ページで値を確かめられなかったサービスは、プリセットに入れません。
- SLA が構成や階層で変わるサービスは、構成ごとに別の `interface` にします。例: ストレージクラス、エディション、単一ゾーンと複数ゾーン。

### 適用単位と `extends`

SLA がどの単位の稼働を約束しているかで、`extends` の先を決めます。

- 1 つのリソースに対する SLA (単一インスタンス、単一 AZ のデータベースなど) は `extends Component` にします。
- 複数ゾーンにまたがる構成全体に対する SLA (Multi-AZ のデータベース、複数ゾーンに置いたインスタンス群など) は `extends Role` にします。その構成を表すロールの `sla` に当たります。ラベルに構成を書きます。
- ゾーンやリージョンについて公表された SLA はないので、`extends Domain` の組み込みの `interface` はありません。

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

## 同梱しているプリセット

`aws` に 29 件、`gcp` に 33 件あります。値はすべて、2026-12-03 に各社の SLA ページから取得した文面で確かめました。一覧は `infracle presets` で見られます。各値の引用文と URL、入れなかったサービスとその理由は [presets/SOURCES.md](../presets/SOURCES.md) にあります。

- 契約がゾーンやリージョンをまたぐ配置を条件にしているものは `extends Role` です。例: EC2 のリージョン単位、ELB、RDS、Aurora、ElastiCache の Multi-AZ、Compute Engine の複数ゾーン、Cloud SQL の HA、DynamoDB のグローバルテーブル、Spanner と Firestore のマルチリージョン。
- リージョン単位やプロジェクト単位で測り、ゾーンを条件にしないマネージドサービスは `extends Component` です。例: DynamoDB、S3、Lambda、Cloud Run、Pub/Sub、Cloud Storage、Cloud NAT。これらをゾーンのドメインに `in` で置くと、`--basis sla` でそのゾーンを吸収します。リージョンのドメインに置いてください。
- AWS のページのいくつかは、約束を返金の表でだけ示します。「Less than X%」の最初の行の X を約束の値として読みました。
- GCP の表は「Cloud Regions (excluding Stockholm)」の値です。ストックホルムの値や GovCloud の値は入れていません。
- Route 53 と Cloud DNS は `sla = 100` です。`--basis sla` では故障しない事象になります。
- 入れなかったもの: SLA の対象から外されている構成 (Cloud SQL の単一ゾーン、共有コアなど)、ページに値のない構成 (Memorystore Basic Tier)、旧世代や代表的でないもの (ElastiCache の旧世代 Multi-AZ、Pub/Sub Lite など)。

## CLI

`infracle presets [<module>]` は組み込みの `interface` を一覧します。モジュールを省くとすべてを出します。各行は `<module>.<名前>`、`extends` の先、ラベル、`name = value` の形の既定値、`source`、`asOf` です。

## 検証

- 展開の等価性: 型注釈を使うモデルと、同じ値を直接書いたモデルで、`check`、`avail`、`cuts`、`verify` の出力が両方の基底で一致する。
- 既存のサンプルと照合用の出力が、バイト単位で変わらない。
- すべての組み込みモジュールが、診断なしで読み込める。すべての組み込みの `interface` が `source` と `asOf` を持ち、`asOf` は日付として読める。
- 誤りの例: 未定義の型、`import` していない型の名前、未知のモジュール、モジュールにない名前の `import`、重なった名前、型にない項目、受け継いだ値の型の誤り。それぞれ 1 つの診断になる。
