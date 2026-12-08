# TypeScript に寄せた型付きの記法

<!-- derived-from ./grammar.md -->
<!-- constrained-by ./network.md#言語への追加 -->

部品を型で書けるようにする設計です。記法は TypeScript に寄せ、型は名前で区別します (公称型)。下の例は `samples/metrics/shop.infra` を書き換えたものです。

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
  in: Az1, fulfils: primary(Database) }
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
meetsRto(Checkout, LoseAz1)
meetsRpo(Checkout, LoseAz1)
meetsRto(Checkout, LoseTokyoData)
meetsRpo(Checkout, LoseTokyoData)

const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ",
  holds: singleActive(Database) }
const CheckoutSelfHeals: Property = { label: "1 ゾーンの障害は修理なしで戻る",
  holds: recovers(Checkout).over("zone").faults(1) }
```

プリセット側は次のようになります。`type` と `in` の制約は、移行の 2 段目で足すものです。

```ts
export interface Ec2Instance extends Component {
  label = "EC2 単一インスタンス"   // 注記。宣言には受け継がれない
  sla = 99.5                       // 既定値。宣言で上書きできる
  type: "vm"                       // 制約。宣言で別の値を書くと型エラー
  in: Zone
  source = "https://aws.amazon.com/compute/sla/"
  asOf = "2026-12-03"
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

## 決めたこと

1. **本物の TypeScript にはしない。** TS の型は構造的部分型です。形が同じなら別の型とみなされず、`Zone` と `Region` は同じ項目を持つので、`in: Zone` と書いてもリージョンを渡せてしまいます。`Ec2Instance` と `RdsSingleAz` も形が同じなので取り違えを止められません。infracle が型で止めたい誤りは、まさにこの取り違えです。そのため、記法だけを TS に似せた独自言語にし、型は名前で区別します。代わりに `tsc` とエディタ補完は使えないので、エディタ支援は自前で用意します。
2. **既定値は `x = v`、制約は `x: T` と書き分ける。** TS の読み方では `sla: 99.5` は「99.5 以外は不可」という制約です。TS のクラスの初期化子にならい、上書きできる既定値は `=` で書きます。
3. **関係は今と同じく部品の側に書く。** `fulfils: AppTier` です。ロールの側に `members: [App1, App2]` と書くと、配置と使い方が別の場所に分かれるためです。
4. **項目名と検査名は camelCase にする。** `maxRepair`、`backsUp`、`meetsRto`、`singleActive` です。TS の見た目に揃えます。

## 規則

### 組み込みの型

| 型 | 元になる宣言 | 項目 |
|---|---|---|
| `Domain` | `domain` | `label`、`description`、`estimate`、`mtbf`、`mttr`、`maxRepair`、`in` |
| `Region`、`Zone` | `domain ... level region`、`level zone` | `Domain` と同じ。`interface Zone extends Domain { level: "zone" }` として組み込む |
| `Component` | `component` | `label`、`description`、`type`、`scope`、`sla`、`estimate`、`mtbf`、`mttr`、`maxRepair`、`backupInterval`、`maxRestore`、`retention`、`in`、`fulfils`、`requires`、`backsUp`、`attaches` |
| `Role` | `role` | `label`、`description`、`sla`、`needs`、`mode`、`switchover`、`fencing`、`replication`、`maxLag`、`requires` |
| `Service` | `service` | `label`、`description`、`slo`、`window`、`rto`、`rpo`、`maxOutages`、`requires` |
| `Scenario` | `scenario` | `label`、`description`、`maxDetection`、`fails`、`destroys`、`corrupts` |
| `Property` | `property` | `label`、`holds` |
| `Network` | なし (ネットワークの追加) | `label`、`description`、`sla`、`estimate`、`mtbf`、`mttr`、`maxRepair`、`in`、`partOf`、`routes` |
| `Link` | なし (ネットワークの追加) | `label`、`description`、`type`、`sla`、`estimate`、`mtbf`、`mttr`、`maxRepair`、`in`、`between` |
| `Flow` | なし (ネットワークの追加) | `label`、`description`、`from`、`to` |

- ドメインの階層は型だけで決まります。`level` は宣言に書けません。`zone` と `region` 以外の階層は、`interface Rack extends Domain { level: "rack" }` のように型を作って使います。`Domain` で宣言したドメインは階層を持ちません。
- `label` は必須です。今の宣言の `"Label"` に当たります。

### `interface`

```ts
interface Rdbms extends Component {
  type: "rdbms"       // 制約: 値がこれと等しい。宣言で省くと、この値になる
  in: Zone            // 制約: 参照先の型が Zone か、Zone を extends した型
  scope: "global" | "external"  // 制約: どれかと等しい
  mtbf: Duration      // 制約: 必須。型は Duration、number、string、boolean
  sla = 99.5          // 既定値: 宣言で上書きできる
}
```

- `extends` は 1 つだけです。組み込みの型か、別の `interface` を書きます。循環はエラーです。
- 子の型は親の既定値を上書きできます。親の制約を緩めることはできず、親の制約と矛盾する既定値や制約はエラーです。
- 1 つの項目に既定値と制約の両方は書けません。
- 元の型が持たない項目はエラーです (今の `UnknownClause`)。
- 今の `profile` のラベル、`source`、`as_of` は、`interface` の注記 `label = "..."`、`source = "..."`、`asOf = "..."` になります。`infracle presets` が表示し、宣言には受け継がれません。
- 使われない `interface` は警告します (今の未使用プロファイルの警告)。

### 宣言

```ts
const App1: Ec2Instance = { label: "app (1a)", mtbf: 720h, in: Az1, fulfils: AppTier }
```

- 型注釈は必須です。値は、型の既定値と制約のリテラルの上に、宣言の値を重ねたものです。宣言の値が勝つのは今と同じです。
- 項目は `,` で区切ります。末尾の `,` は書けます。改行は意味を持ちません。
- 値は、文字列 `"..."`、数、時間 `720h`、`true` と `false`、名前、並び `[A, B]` です。`routes` だけは、オブジェクトリテラル `{ 宛先: ホップ, ... }` も取ります。キーは名前か `default` で、値は名前か名前の並びです。入れ子にはできず、ほかの項目に書くと `InvalidClause` です。今の `on`/`off` は `true`/`false` に、`level`、`scope`、`type`、`mode`、`replication` の語は文字列になります。
- 関係の項目 (`in`、`fulfils`、`requires`、`backsUp`、`attaches`、`partOf`、`between`、`from`、`to`、`fails`、`destroys`、`corrupts`) は、名前 1 つか並びをとります。今の `primary` と `soft` は、`fulfils: primary(Database)`、`requires: [Database, soft(Session)]` と書きます。猶予のある依存は `soft(Compaction, 1h)` です ([delayed.md](./delayed.md))。
- 名前は宣言の順序に関係なく参照できます。ロールのメンバーの順序は、今と同じくコンポーネントの宣言の順序です。

### 検査と性質

```ts
survives(Checkout, LoseAz1)
tolerates(Checkout, 1).over("zone")
meetsRto(Checkout, LoseAz1)
const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ", holds: singleActive(Database) }
```

- 検査は関数呼び出しのまま、名前を camelCase にします。`.over(...)` の階層は文字列です。
- `always(up(A) or up(B))` の式の形は変えません。

### import

- `import { Ec2Instance, RdsMultiAz } from "aws"` で、組み込みモジュールの型を名前で取り込みます。`aws.X` の形はなくなります。
- `from "./lib/x.infra"` のように `./` か `../` で始まる文字列は、利用者のライブラリ (`export interface` を持つファイル) を指します。設計は [import.md](./import.md) にあります。
- 取り込んだ名前が別の宣言や型と重なると、エラーです。
- `module` 宣言は今のまま残します。

### 古い形への診断

言語はまだ公開していないので、古い形を残す期間は設けません。古い宣言の語 (`domain`、`component`、`role`、`service`、`scenario`、`profile`、`property`) で始まる行と、`from` 節は、新しい形を示すエラー 1 つにします。古い検査名 (`meets_rto` など) と snake_case の項目名も、新しい名前を示すエラーにします。前回の移行で足した、関係の述語と引用符付きの時間への診断は消します。

## 移行

- 変換はスクリプト `scripts/migrate-ts.py` で行います。対象は、サンプル、組み込みプリセット、Rust のテストに埋め込んだモデル、プロトタイプの入力、文書のコード例です。
- 2 段で進めます。
  1. **記法だけを変える。** 今のプロファイルの値はすべて既定値 (`=`) に移します。意味は変わらないので、出力は変換前と一致します。
  2. **プリセットに制約を足す。** 例えば `Ec2Instance` に `in: Zone`、`RdsMultiAz` に `mode: "failover"` です。足した制約にサンプルが反しないことを確かめます。反するサンプルは、モデルの誤りか制約の誤りかを判断して、文書に残します。
- Python のプロトタイプ (`infracle_proto.py`、`temporal_proto.py`、`rto_proto.py`) のパーサーも新しい形に直します。照合用の出力はプロトタイプから作るからです。

## 検証

- 1 段目の前後で、すべてのサンプルの `check`、`avail`、`cuts`、`impact`、`verify` の出力と終了コードが、両方の基底で一致すること。違ってよいのは、行と列の番号、検査名と項目名の綴り (`meets_rto` と `meetsRto`、`.over(zone)` と `.over("zone")` など)、構文を引用する診断の文面だけです。綴りの違いは比較スクリプトの対応表で吸収し、その表を残します。
- 照合用の出力ファイルが、プロトタイプを直したあとで作り直しても変わらないこと。
- 新しい診断 (型の制約違反、参照先の型の違い、必須項目の欠落、元の型にない項目、`extends` の循環、名前の重なり、古い形) が、それぞれ 1 つの診断になること。
- ランダムなモデルの生成器 (`cross_check.rs`、`outage.rs`、`rpo.rs`) を新しい形で生成するように直し、網羅の下限とテストの件数が前後で変わらないこと。
- リポジトリ全体に古い宣言の語で始まる行が残っていないこと。残ってよいのは、古い形への診断を確かめるテストと、`docs/grammar.md` などの経緯の文書だけです。

## 実装で決めたこと

1 段目の実装で、この文書が決めていなかった点や、実装すると誤りだった点を、次のように決めました。

<!-- derived-from #規則 -->

### 規則の補足

- **同じ名前の `interface` と `const` は `DuplicateDeclaration` です。** `NameOverlap` は、組み込みの型の名前 (`Zone`、`Component` など) と、`import` した名前が別の型、宣言、別の `import` と重なる場合に使います。名前の重なりはどちらの場合も 1 つの診断です。
- **`interface` の本体の関係の項目は、制約だけを書けます。** `in = A` のような既定値は `InvalidClause` です。関係は宣言ごとの構成で、型の既定値にすると、使われ方が型の側に隠れるからです。
- **型から受け継いだ値の誤りは、`const` の型注釈の位置に出します。** メッセージに `(inherited from `X`)` を付けます。宣言が書いた値の誤りは、その値の位置です。今の `from` 項目の規則と同じです。
- **制約に反した値は、読まなかったものとして捨てます。** そのため、1 つの誤りが `ConstraintViolation` と `InvalidClause` の 2 つにならず、必須の項目を書いた値が反した場合も `MissingField` を重ねません。
- **`TypeMismatch` でも関係は残します。** 参照先の型が違う名前も、ノードとしてはそこに置かれたままにします。そうしないと、置かれなくなった部品に `UnplacedComponent` が続けて出て、1 つの誤りが 2 つの診断になるからです。
- **取り込めなかった `import` の名前は、`import` の位置で 1 回だけ報告します。** その名前を型に使う宣言には、続けて診断を出しません。`UnknownModule` の位置は、モジュールの文字列です。
- **`extends` を省いた `interface` は `Syntax` です。** `interface X extends Component { ... }` の書き方をメッセージで示します。
- **`export` は組み込みモジュールとライブラリの `interface` に付けます。** `export interface` を持つファイルはライブラリで、モデルのメンバーになりません ([import.md](./import.md))。組み込みモジュールに `export interface` 以外の項目があると `UnknownKind` です。ライブラリには `module`、`import`、`export interface` 以外の項目も書けません。
- **`label` は必須です。** 書かないと `MissingField` です。`Property` は `holds` も必須です。`interface` の `label = "..."` は注記で、宣言には受け継がれません。
- **仕様の例の誤りを直しました。** `interface` の例の `mode: "failover" | "quorum"` は、`Component` にない項目でした。和の制約の例を `scope: "global" | "external"` に改めました。
- **既定値の誤りも制約と同じ扱いです。** 既定値が自分の型の制約に反する、または子の型の既定値や制約が親の制約に反すると、`ConstraintViolation` です。子の制約が親の制約を満たす範囲に狭まるときは、書けます。
- **`level` を書けるのは `interface` だけです。** 宣言に書くと `InvalidClause` で、型の注釈で決めるよう促します。階層名 `"partition"` は、`.over("partition")` のために予約するので、`interface` の `level` に書けません。
- **`fencing` は `true` と `false` です。** 今の `on` と `off` は `InvalidClause` です。`level`、`scope`、`type`、`mode`、`replication` の語は、引用符のない語を書くと同じく `InvalidClause` です。

### 古い形への診断

- 古い宣言の語で始まる行は、`OldForm` の 1 つの診断にします。メッセージは `const A: Component = { label: "...", ... }` の形を示します。続く項目は読み飛ばし、続けて別の診断を出しません。
- `import aws`、`from` 項目、古い検査名 (`meets_rto`、`meets_rpo`、`single_active`)、snake_case の項目名 (`max_repair`、`backup_interval`、`max_restore`、`max_lag`、`max_outages`、`max_detection`、`backs_up`、`as_of`)、引用符のない階層名 `.over(zone)` も、それぞれ `OldForm` の 1 つの診断で、新しい書き方を示します。
- 前回の移行で足した診断のうち、引用符付きの時間への専用の診断は消しました。引用符付きの時間は、ほかの型に合わない値と同じ `InvalidClause` です。関係の述語 (`placed(A, D)` など) への専用の診断も消しました。`UnknownPredicate` が使える検査の名前を示します。

### 出力と移行

- **コマンドの出力の見出しは変えません。** `service Checkout "注文確定"`、`property NoSplitBrain: ...` などです。出力は読み手の言葉で、書く記法とは別だからです。検証の「違ってよいもの」を、行と列の番号、検査名と項目名の綴り (`meetsRto` など、`.over("zone")`)、構文を引用する診断の文面に限るためにも、見出しは同じでなければなりません。
- **`infracle presets` の 1 行の形は `<module>.<Id>  extends <Type>  "<label>"  <name> = <value> か <name>: <constraint>...  source = "..."  asOf = "..."` です。** 項目は `interface` に書いた順に並びます。比較スクリプトは、前の形をこの形へ書き換え、2 段目で足した制約を新しい一覧から除いてから照合します。
- **移行スクリプトは、組み込みの型の名前と同じ Id のプロファイルに `Profile` を足します。** 例: `profile Zone` は `interface ZoneProfile`。衝突しない場合は Id をそのまま使います。
- **ドメインの階層は、`interface` で作ります。** `level rack` は `interface Rack extends Domain { level: "rack" }` と `const R1: Rack = { ... }` に移ります。`level zone` と `level region` は、組み込みの `Zone` と `Region` です。
- **照合用の出力ファイルは、プロトタイプの綴りのままです。** プロトタイプは新しい記法を読み、内部では前の名前 (`max_repair`、`meets_rto`) を使って出力します。そのため、`scripts/gen-oracle.sh` で作り直しても `crates/infracle-cli/tests/oracle/` は 1 バイトも変わりません。テストは、検査名と `.over("zone")` を前の綴りへ戻して照合します。
- **見比べの表の数値は、実測と違いました。** 実測では、`samples/metrics/shop.infra` はコメントと空行を除いて、移行前が 45 行 2365 文字 (改行を含む)、移行後が 47 行 2821 文字です。行は約 4%、文字は約 19% 増えました。型 `Rdbms` を使わないためです。表の 49 行、2783 文字は、型の定義を除いた見積もりで、規模の見当としては合っています。
- **2 段目は済みです。** 組み込みのプリセットに制約を足しました。一覧と、付けなかったものの理由は [presets.md](./presets.md#プリセットが持つ制約) にあります。以下は 1 段目の時点の記録です: 組み込みのプリセットはすべて既定値 (`=`) のままで、制約を足していません。制約の仕組み (リテラル、和、型の名前、必須、`extends` の連鎖、新しい診断) は実装し、テスト用のモデルで確かめました (`crates/infracle-core/tests/interfaces.rs`)。
