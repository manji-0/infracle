# TypeScript に寄せた記法 (試案)

<!-- derived-from ./grammar.md -->

部品を型で書けるようにする試案です。記法は TypeScript に寄せます。実装はまだしていません。`samples/metrics/shop.infra` を書き換えて、今の記法と見比べます。

## 考え方

TypeScript の 3 つの道具を、そのまま 3 つの役目に当てます。

| TypeScript | infracle での意味 | 今の記法 |
|---|---|---|
| `interface X extends Y { ... }` | 部品の型。既定値と制約を持つ | `profile X ... of component` (既定値だけ) |
| `const A: X = { ... }` | 宣言。型 `X` の値と制約を受け継ぐ | `component A ... from X` |
| 関数呼び出し `f(a, b)` | 検査 | `survives(Checkout, LoseAz1)` (変わらない) |

型が持つ制約は、書いた時点で検査します。例えば次の誤りです。

- `in: Zone` と書いた型の部品を、リージョンに置く。
- `of role` のプリセットを部品に付ける (今の `WrongKind`)。
- 型が必須とする節 (`mtbf` など) を書き忘れる。

ドメインの階層 (`level region`) も型になります。`const Az1: Zone = { ... }` と書けば、`level zone` は要りません。

## 書き換えた例

```ts
module shop.metrics
import { Ec2Instance, NatGateway, S3Standard, Route53HostedZone, ElbMultiAz, RdsMultiAz } from "aws"

// ---- 型 ------------------------------------------------------------------------
interface Rdbms extends Component {
  type: "rdbms"
  in: Zone                    // ゾーンにしか置けない
  mtbf: Duration              // 必須
  mttr: Duration
}

// ---- fault domains -------------------------------------------------------------
const Tokyo: Region = { label: "ap-northeast-1",  mtbf: 43800h, mttr: 2h }
const Az1:   Zone   = { label: "ap-northeast-1a", mtbf: 8760h,  mttr: 4h, in: Tokyo }
const Az2:   Zone   = { label: "ap-northeast-1c", mtbf: 8760h,  mttr: 4h, in: Tokyo }
const Osaka: Region = { label: "ap-northeast-3",  mtbf: 43800h, mttr: 2h }

// ---- components ----------------------------------------------------------------
const Dns: Route53HostedZone = { label: "Route 53", scope: "global", mtbf: 8000h, mttr: 10m,
  fulfils: Resolve }
const Lb: Component = { label: "ALB", type: "lb", mtbf: 8000h, mttr: 20m, in: Tokyo,
  fulfils: Ingress }
const App1: Ec2Instance = { label: "app (1a)", mtbf: 720h, mttr: 45m, maxRepair: 2h,
  in: Az1, fulfils: AppTier, requires: [EgressA] }
const App2: Ec2Instance = { label: "app (1c)", mtbf: 720h, mttr: 45m, maxRepair: 2h,
  in: Az2, fulfils: AppTier, requires: [EgressB] }
const NatA: NatGateway = { label: "NAT gateway (1a)", mtbf: 4000h, mttr: 30m,
  in: Az1, fulfils: EgressA }
const NatB: NatGateway = { label: "NAT gateway (1c)", mtbf: 4000h, mttr: 30m,
  in: Az2, fulfils: EgressB }
const Db1: Rdbms = { label: "RDS primary (1a)", mtbf: 2000h, mttr: 1h,
  in: Az1, fulfils: Database, primary: true }
const Db2: Rdbms = { label: "RDS standby (1c)", mtbf: 2000h, mttr: 1h,
  in: Az2, fulfils: Database }
const Snap: S3Standard = { label: "スナップショット (大阪)", backupInterval: 1h, maxRestore: 30m,
  in: Osaka, backsUp: Database }
const PayGw: Component = { label: "payment gateway", type: "external", scope: "external",
  mtbf: 4000h, mttr: 30m, fulfils: Payment }

// ---- roles ---------------------------------------------------------------------
const Resolve:  Role       = { label: "名前解決", needs: 1 }
const Ingress:  ElbMultiAz = { label: "L7 負荷分散", needs: 1 }
const AppTier:  Role       = { label: "注文 API", needs: 1, requires: [Database] }
const EgressA:  Role       = { label: "外向き通信 (1a)", needs: 1 }
const EgressB:  Role       = { label: "外向き通信 (1c)", needs: 1 }
const Database: RdsMultiAz = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s,
  fencing: true, replication: "sync" }
const Payment:  Role       = { label: "決済", needs: 1 }

// ---- service and its objectives ------------------------------------------------
const Checkout: Service = { label: "注文確定", slo: 99.9, window: 30d, maxOutages: 20,
  rto: 15m, rpo: 5m,
  requires: [Resolve, Ingress, AppTier, Database, Payment] }

// ---- scenarios and assertions --------------------------------------------------
const LoseAz1:       Scenario = { label: "1a 全断", fails: [Az1] }
const LoseTokyoData: Scenario = { label: "東京リージョンのデータ喪失", destroys: [Tokyo] }

survives(Checkout, LoseAz1)
tolerates(Checkout, 1).over("zone")
meets_rto(Checkout, LoseAz1)
meets_rpo(Checkout, LoseAz1)
meets_rto(Checkout, LoseTokyoData)
meets_rpo(Checkout, LoseTokyoData)

const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ",
  holds: single_active(Database) }
const CheckoutSelfHeals: Property = { label: "1 ゾーンの障害は修理なしで戻る",
  holds: recovers(Checkout).over("zone").faults(1) }
```

プリセット側は次のようになります。

```ts
export interface Ec2Instance extends Component {
  label = "EC2 単一インスタンス"   // 既定値。宣言で上書きできる
  sla = 99.5
  type: "vm"                       // 制約。宣言で別の値を書くと型エラー
  in: Zone
  source: "https://aws.amazon.com/compute/sla/"
  asOf: "2026-12-03"
}
export interface RdsMultiAz extends Role {
  sla = 99.95
  mode: "failover"                 // フェイルオーバー以外の使い方を禁じる
}
```

## 見比べ

| 観点 | 今の記法 | TS 寄せ |
|---|---|---|
| 量 (shop.infra、コメントと空行を除く) | 45 行、2194 文字 | 49 行、2783 文字 (型 `Rdbms` の定義を除く)。行は約 1 割、文字は約 3 割増える。増えるのは `{ }`、`:`、`,`、引用符 |
| 読み手 | 独自の語順を覚える必要がある | TS を知っていれば構造が読める |
| エディタ支援 | 自前で作るしかない | 自前で作るしかない (本物の TS ではないため) |
| 型の居場所 | `from` 節 1 つ | 注釈 `: X` で、どの宣言にも同じ位置 |
| 検査の書き方 | 変わらない | 変わらない (もともと関数呼び出しの形) |

## 決めること

1. **本物の TypeScript にはしない (決定)。** TS の型は構造的部分型です。形が同じなら別の型とみなされず、`Zone` と `Region` は同じ項目を持つので、`in: Zone` と書いてもリージョンを渡せてしまいます。`Ec2Instance` と `RdsSingleAz` も形が同じなので取り違えを止められません。infracle が型で止めたい誤りは、まさにこの取り違えです。そのため、記法だけを TS に似せた独自言語にし、型は名前で区別します (公称型)。ある型を別の型の代わりに使えるのは、`extends` で宣言したときだけです。代わりに `tsc` とエディタ補完は使えないので、エディタ支援は自前で用意します。

2. **既定値と制約をどう書き分けるか。** TS では型は値を持たず、`sla: 99.5` は「99.5 以外は不可」という制約と読まれます。ところが型を入れる目的は、上書きできる既定値 (`sla`、`label`) と、破れない制約 (`mode: "failover"`、`in: Zone`) の両方を持たせることです。この試案では、TS のクラスの初期化子にならって、既定値を `sla = 99.5`、制約を `type: "vm"` と書き分けました。別案は、TS に忠実に、値を `{ ...aws.ec2Instance, ... }` の展開で書き、型注釈には制約だけを持たせる形です。この形では同じ名前を 2 回書くことになります。
3. **関係の向き。** 今と同じく、部品の側に `fulfils: AppTier` を書きます。TS の感覚ではロール側に `members: [App1, App2]` と書く方が自然ですが、配置と使い方が離れてしまいます。
4. **節名の綴り。** `max_repair` を TS 流の `maxRepair` にするか。検査名 (`meets_rto`) との揃え方も決めます。
