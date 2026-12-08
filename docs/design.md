# infracle 設計: インフラ構成の稼働率と障害耐性を検査する DSL

infracle は、インフラ構成を型付きのノードとして書き、サービスの想定稼働率、障害シナリオ、障害耐性を検査する DSL とツールです。書き方と検証の姿勢は [rdra-ish](../../rdra-ish-dsl/README.md) に倣います。この文書は v1 の設計を定めます。[プロトタイプ](../prototype/infracle_proto.py)は使い捨てで、この文書の数値を再現するためだけにあります。

## 目的と範囲

infracle が答える問いは次の 4 つです。

1. サービスの想定稼働率はいくつか。SLO を満たすか。
2. どの障害の組み合わせでサービスが止まるか。単一障害点はどれか。
3. 名前を付けた障害シナリオ (1 ゾーン全断など) でサービスは動き続けるか。縮退するか。
4. 任意の n 個の障害に耐えるか。

この文書は障害の組み合わせを静的に扱う検査を定めます。フェイルオーバーの順序やスプリットブレインのような時間の性質は、[temporal.md](./temporal.md) が定めます。容量の縮退は [degraded.md](./degraded.md) が定めます。どれにも含めないものは[範囲外](#範囲外)にあります。

## 意味論の核: 基本事象と構造関数

すべての検査は 1 つの意味論を読みます。

- **基本事象** は独立に故障する単位です。コンポーネントの内在故障と、障害ドメイン (リージョン、ゾーン、プロバイダ、ラックなど) の故障が、それぞれ 1 つの基本事象です。
- **構造関数** は、故障した基本事象の集合を受け取り、各ノードが稼働しているかを返す単調なブール関数です。

ノードごとの稼働条件は次のとおりです。

| ノード | 稼働する条件 |
|---|---|
| `domain` | 自身が故障しておらず、`in` で挙げた親ドメインがすべて稼働している |
| `component` | 自身が故障しておらず、`in` で挙げたドメインがすべて稼働し、`requires` するロールがすべて稼働している |
| `role` | `fulfils` で自分を挙げたコンポーネントのうち `needs` 個以上が稼働し、`requires` するロールがすべて稼働している。データを複製するリングは [replicas.md](./replicas.md) の数え方による |
| `service` | `requires` するロールがすべて稼働している |

想定稼働率は、基本事象の稼働確率から構造関数が真になる確率を厳密に計算した値です。辺に沿って稼働率を掛け合わせる計算は採りません。共有された依存を 2 回数え、同じゾーンの冗長を独立とみなすからです。[shared-zone](../samples/shared-zone/shared-zone.infra) では、同じゾーンの VM 2 台について、掛け算が 99.99978% を出して SLO 99.99% を満たすと判定します。厳密な値は 99.94990% で、SLO を満たしません (プロトタイプで計測)。

障害ドメインを基本事象にする理由は、独立性の仮定を正しくするためです。ゾーン障害を基本事象として持たないモデルでは、同じゾーンの 2 台の故障が独立とみなされ、数値が意味を失います。

## 言語

宣言の形は TypeScript に寄せた `const <Id>: <Type> = { <field>: <value>, ... }` です。型は名前で区別します (公称型)。設計の理由は [ts-syntax.md](./ts-syntax.md) にあります。以前の `<kind> <Id> "Label" [clause value]...` の形は [grammar.md](./grammar.md) に経緯として残っています。関係は、宣言の項目 (`in`、`fulfils`、`requires` など) で書きます。アサーションは検査 `name(A, B)` とチェーンメソッド `.name(...)` で書きます。性質は `const <Id>: Property` の `holds` に書きます。`module` は rdra-ish の規則に従います。`import` は `import { A, B } from "aws"` の形です。

rdra-ish と同じく、ノードの型はそれを読む出力があるときだけ言語に入れます。v1 のノードの根の型は次の 5 つです。ほかに、ノードではない `Property` があります。

| 型 | 何か | 読む出力 |
|---|---|---|
| `Domain` | 障害ドメイン。階層 (`Region`、`Zone` など) は、型が決める | 構造関数、`tolerates(...).over("level")`、図 |
| `Component` | 配置されるインフラ要素。`type` (lb, vm, rdbms など) を持つ | 構造関数、カットセット、図 |
| `Role` | コンポーネント群が果たす役割。`needs` で k-of-n の冗長を表す | 構造関数、フェイルオーバー項、図 |
| `Service` | 利用者に見える機能。`slo` と `window` を持つ | SLO 判定、全アサーション |
| `Scenario` | 名前付きの障害集合 | `survives` |

設計レビューの主要な指標のうち、どれをこの言語で検証できるかは [metrics.md](./metrics.md) にまとめています。ノードではない宣言として `interface` があります。項目の値に型として名前を付け、`const` の型注釈で複数のノードから参照します。AWS と GCP の SLA は、組み込みモジュールの `interface` として同梱しています。[presets.md](./presets.md) に定めます。

役割をノードにしたのは、冗長の判定をロールに置くためです。「注文 DB」というロールは、プライマリとスタンバイのどちらか 1 台が動けば果たせます。この判定を `needs: 1` として書き、検査器が読みます。

### 項目

| 項目 | 付く型 | 意味 |
|---|---|---|
| `level` | `Domain` | ドメインの階層名。型が決める。`tolerates(...).over("level")` が読む |
| `type` | `Component` | 種別。図と一覧が読み、計算は読まない |
| `scope` | `Component` | `"global"` または `"external"`。ドメインに置かないことが意図どおりであると示し、`UnplacedComponent` を抑える |
| `sla` | `Component`, `Role` | ベンダーが契約で約束する稼働率 (%)。契約が覆う単位に付ける |
| `estimate` | `Domain`, `Component` | 計算に使う稼働確率の見積もり (%) |
| `mtbf`, `mttr` | `Domain`, `Component` | 平均故障間隔と平均復旧時間。`estimate` がなければ `mtbf / (mtbf + mttr)` を稼働確率にする。フェイルオーバー項は、稼働中の故障率 `1 / mtbf` から切り替えの頻度を求める |
| `needs` | `Role` | 稼働に必要なメンバー数 k |
| `mode`, `switchover` | `Role` | `mode: "failover"` のとき、プライマリの故障ごとに `switchover` の停止が起きる |
| `maxRepair` | `Domain`, `Component` | 故障してから稼働に戻るまでの時間の上限。`mttr` とは別で、`meetsRto` と猶予のある依存 ([delayed.md](./delayed.md)) が読む |
| `slo`, `window` | `Service` | 目標稼働率と計測期間 |
| `rto` | `Service` | 復旧時間の目標。`meetsRto` が比べる |

### 関係の項目と検査

関係は、主語になる宣言の項目で書きます。値は名前 1 つか、`[A, B]` の形の名前の並びです。

| 項目 | 付く型 | 意味 |
|---|---|---|
| `in` | `Domain`、`Component` | 並びのドメインに含まれる、または置かれる。複数書くと、すべてが稼働していることが要る |
| `fulfils` | `Component` | 並びのロールのメンバー。名前を `primary(...)` で包むと、フェイルオーバーの現用系を示す |
| `requires` | `Component`、`Role`、`Service` | 並びのロールが稼働しないと稼働しない。名前を `soft(...)` で包むと、縮退だけを起こす依存。`soft(X, 1h)` は 1h より長く止まると止める依存 ([delayed.md](./delayed.md)) |
| `fails` | `Scenario` | 並びの基本事象がシナリオで故障する |

アサーションは検査の形で書きます。

| 検査 | シグネチャ | 意味 |
|---|---|---|
| `survives` | `(Service, Scenario)` | シナリオの下でサービスが稼働する、というアサーション |
| `tolerates` | `(Service, n)` | 任意の n 個以下の基本事象の故障でサービスが稼働する、というアサーション。`.over("level")` でその level のドメインに数え上げを絞る |
| `meetsRto` | `(Service, Scenario)` | シナリオの事象が時刻 0 に壊れたあと、サービスが `rto` 以内に戻る、というアサーション |

`requires` をコンポーネントに付けると、ゾーンに閉じた依存を書けます。[checkout-fixed](../samples/checkout/checkout-fixed.infra) では、`App1` は 1a の NAT だけを、`App2` は 1c の NAT だけを使います。ロールに付けると、メンバー全員に共通の依存になります。

### 例

[checkout](../samples/checkout/checkout.infra) の抜粋です。

```text
const Az1: Zone = { label: "ap-northeast-1a", mtbf: 8760h, mttr: 4h, in: Tokyo }

const Db1: Component = { label: "RDS primary (1a)", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az1,
  fulfils: primary(Database) }
const Db2: Component = { label: "RDS standby (1c)", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az2,
  fulfils: Database }

const Database: Role = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s, sla: 99.95 }
const AppTier: Role = { label: "注文 API", needs: 1, requires: [Database, soft(Session)] }

const Checkout: Service = { label: "注文確定", slo: 99.9, window: 30d, requires: [Database] }

const LoseAz1: Scenario = { label: "1a 全断", fails: [Az1] }
survives(Checkout, LoseAz1)
tolerates(Checkout, 1).over("zone")
```

## SLA、SLO、見積もりの区別

<!-- constrained-by #意味論の核-基本事象と構造関数 -->

3 つの数値は別物で、混ぜると判定が意味を失います。

- `sla` はベンダーの契約上の下限です。返金の条件であり、実際の稼働確率ではありません。
- `slo` はサービスに課す目標です。`service` だけが持ちます。
- `estimate` と `mtbf`/`mttr` は計算の入力です。

`sla` は契約が覆う単位に付けます。RDS Multi-AZ の SLA はプライマリとスタンバイの組を覆うので、`Db1` と `Db2` ではなくロール `Database` に付けます。各メンバーに付けると、同じゾーン障害を 2 回数えます。

計算の基底は `--basis` で選びます。

- `--basis estimate` (既定) は `estimate` と `mtbf`/`mttr` を使います。
- `--basis sla` は契約だけを根拠にします。`sla` を持つコンポーネントとロールは、それぞれ 1 つの基本事象になります。その配置とメンバーは契約に含まれるとみなし、構造関数から外します。`requires` の先は外しません。契約の下限を独立に組み合わせた値なので、契約をまたぐゾーンの共有は見えません。 同じ理由で、畳まれた事象を故障させる `survives` と、畳まれたドメインを故障させる `tolerates(...)` は、この基底では `not decided` (`VacuousUnderSla`) です。畳まれた事象とは、サービスの回路にある `sla` ノードが覆う配置先のドメインとメンバーです。事象が別の経路で回路に残っていても、契約が覆うノードへの影響は見えないので、畳まれたものとして数えます。警告にしないのは、`met` と読まれる出力が残ると、検査していない構成を検査済みと誤解させるからです。

結果には使った基底を必ず書きます。基底に必要な数値がない基本事象がサービスの台にあれば、そのサービスの稼働率は `not decided` です。1.0 とみなすことはしません。

## 検査

<!-- constrained-by #意味論の核-基本事象と構造関数 -->

### check: 静的検査

モデルを読み込み、次をエラーまたは警告にします。

- `RequiresCycle` (エラー): `requires` の閉路。構造関数が定まりません。
- `RoleUnderfilled` (エラー): `needs` がメンバー数を超えるロール。
- `PrimaryMissing` (エラー): `mode: "failover"` なのに `primary` を付けたメンバーがないロール。
- `UnplacedComponent` (警告): どのドメインにも置かれず、`scope` も持たないコンポーネント。障害ドメインの共有を見落とします。
- `OrphanComponent` (警告): どのロールにも属さないコンポーネント。どの出力も読みません。
- `VacuousScenario` (警告): サービスの台に 1 つも当たらないシナリオ。

### avail: 想定稼働率と SLO 判定

サービスごとに次を出します。

- 構造関数の台にある基本事象の数。
- 厳密な稼働率。
- フェイルオーバー項。`mode: "failover"` のロールごとに、事象 1 つの故障でプライマリが止まり、サービスは止まらない遷移の頻度を求めます。その頻度に `switchover` を掛け、和を不稼働率に加えます。サービスを止める遷移の停止は厳密な稼働率がすでに数えているので、加えません。この項は一次近似で、切り替えの最中の故障を無視します。結果にもそう書きます。式は [formal.md](./formal.md#稼働率と-slo-の判定) にあります。
- 集めた事象に `mtbf` がない場合は、SLO 判定を `not decided` にして `FailoverRateMissing` を出します。部分和で判定することはしません。
- soft 依存まで稼働する確率 (縮退していない確率)。
- SLO 判定。不稼働率 `(1 - 稼働率) + フェイルオーバー項` を `1 - slo` と比べます。比較は浮動小数点でなく有理数で行います。期間中の想定停止時間と、エラーバジェットを分で示します。

### cuts: 最小カットセット

サービスを止める基本事象の最小集合を、大きさの昇順に `--max-cut` (既定 3) まで列挙します。大きさ 1 のカットセットが単一障害点です。

### survives と tolerates

`survives(S, Sc)` はシナリオの基本事象を故障させ、S が稼働するかを判定します。結果は `up`、`degraded` (hard 依存は稼働し、soft 依存が止まるか、`degradedBelow` のロールが余裕を失っている)、`down` のどれかです。`down` なら unmet です。`.fullyUp()` を付けると、`up` でなければ unmet です。

`tolerates(S, n)` は、大きさ n 以下のカットセットがないときに met です。unmet のときは最小のカットセットを反例として、その基本事象の宣言位置とともに出します。`.fullyUp()` を付けると、`degraded` にする故障 (soft 依存、`degradedBelow` の余裕) も数えます。

### meetsRto

`meetsRto(S, Sc)` は、シナリオの事象が時刻 0 に同時に壊れてから、サービスが戻るまでの時間を、各事象の `maxRepair` とフェイルオーバーの `switchover` から求め、`rto` と比べます。`maxRepair` のない事象は `not decided` の理由になりえます。計算と判定は [rto.md](./rto.md) が決め、構造は `estimate` 基底のものを読みます。

## 出力の約束

rdra-ish の[検証の姿勢](../../rdra-ish-dsl/docs/vision.md#verification-is-bounded-fails-closed-and-points-at-the-model)をそのまま引き継ぎます。

- 結果の先頭に `bounds:` 行を出します。計算法、カットセットの上限、基底、BDD の節点上限です。
- 上限に達した計算は `not decided` を返します。数値のない入力も `not decided` です。どちらも成功とはみなしません。
- アサーションはそれぞれ名前付きの判定になり、反例はソースの位置を指します。
- サンプルは先頭の `// expect` 行に期待する判定を書き、CI がそれと照合します。

## 実装構成

<!-- constrained-by #検査 -->

Rust のワークスペースで、rdra-ish と同じ分け方にします。

| crate | 役割 |
|---|---|
| `infracle-syntax` | 字句解析、構文解析、AST、フォーマッタ |
| `infracle-core` | 名前解決、静的検査、構造関数の構築、BDD、確率計算、カットセット |
| `infracle-emit` | Mermaid の構成図、Markdown と CSV の表 |
| `infracle-cli` | `check`, `avail`, `cuts`, `verify` (全アサーション)、`diagram` |

rdra-ish の crate はそのまま使えません。`rdra-ish-syntax` の字句解析器は kind を固定のトークンとして持つからです (`crates/rdra-ish-syntax/src/token.rs` の `Token`)。借りるのは構文の形、診断の書式、`module`/`import` の解決規則です。

厳密計算は構造関数を BDD に変換して行います。BDD の上で稼働確率は節点数に比例する時間で求まり、最小カットセットも BDD から取り出せます。プロトタイプは台の全割り当てを列挙しますが、これは 12 事象の例を確かめるためだけのものです。

## 範囲外

<!-- constrained-by #意味論の核-基本事象と構造関数 -->

- **時間の長さ。** 検知の遅れや RTO は、[temporal.md](./temporal.md) の遷移系では順序としてしか現れません。停止時間の長さは、この文書のフェイルオーバー項だけが扱います。復旧時間を目標と比べる検査は、実装済みです。[rto.md](./rto.md) の `meetsRto` が扱います。
- **クォーラムと連鎖障害。** 過半数で動くロールの失い方や、負荷の移動による連鎖障害は、静的な検査にも遷移系にもまだありません。
- **負荷に依存する `needs`。** ピーク時だけ 2 台必要、という条件は書けません。
- **ドメイン以外の相関故障。** 同じ AMI の不具合や、同じ設定変更による同時故障は、共通の `domain` を宣言して表すしかありません。
- **計画停止。** メンテナンス窓は計算に入りません。

## プロトタイプで確かめたこと

<!-- derived-from #意味論の核-基本事象と構造関数 -->
<!-- derived-from #検査 -->

`python3 -I prototype/infracle_proto.py <file> [--basis sla]` で再現できます。サンプルの `sla`、`mtbf`、`mttr`、`estimate` は説明用の値で、ベンダーの公表値ではありません。

| サンプル | 基底 | 厳密な稼働率 | 辺の掛け算 | switchover 込み | SLO 判定 (想定停止 / バジェット、30 日) |
|---|---|---|---|---|---|
| checkout | estimate | 99.88363% | 99.87884% | 99.88280% | 99.9% unmet (50.6 分 / 43.2 分) |
| checkout-fixed | estimate | 99.93911% | 99.93878% | 99.93809% | 99.9% met (26.7 分 / 43.2 分) |
| checkout | sla | 99.87755% | 99.82761% | 99.87755% | 99.9% unmet (52.9 分 / 43.2 分) |
| checkout-fixed | sla | 99.88744% | 99.83749% | 99.88744% | 99.9% unmet (48.6 分 / 43.2 分) |
| shared-zone | estimate | 99.94990% | 99.99978% | 99.94990% | 99.99% unmet (21.6 分 / 4.3 分) |

アサーションの判定は次のとおりです (基底 estimate)。

| サンプル | アサーション | 判定 |
|---|---|---|
| checkout | `tolerates(Checkout, 1).over("zone")` | unmet。反例は `{Az1}` |
| checkout | `survives(Checkout, LoseAz1)` | unmet。down |
| checkout | `survives(Checkout, LoseCache)` | met。degraded |
| checkout-fixed | `tolerates(Checkout, 1).over("zone")` | met |
| checkout | `meetsRto(Checkout, LoseAz1)` | not decided。`RepairUnbounded: Az1`、平均は 4h |
| checkout | `meetsRto(Checkout, LoseApps)` | unmet。2h、App1 の修理が決める |
| checkout | `meetsRto(Checkout, LoseCache)` | met。0s |
| checkout-fixed | `survives(Checkout, LoseAz1)` | met。degraded |
| checkout-fixed | `meetsRto(Checkout, LoseAz1)` | met。60s 以内、Database の切り替えが決める |
| checkout-fixed | `meetsRto(Checkout, LoseCache)` | met。0s |
| shared-zone | `tolerates(Api, 1)` | unmet。反例は `{Az1}` |

checkout の単一障害点は `Az1`、`NatA`、`Dns`、`Lb`、`PayGw`、`Tokyo` です。`Az1` と `NatA` は、NAT が 1a にしかないことから来ます。checkout-fixed は 1c に NAT を足し、各アプリを同じゾーンの NAT に依存させて、この 2 つを消しました。残る 4 つは、単一コンポーネントとして書いたマネージドサービスとリージョンです。

checkout-fixed は見積もりでは SLO を満たし、契約だけでは満たしません。契約の下限で SLO を約束するなら、構成をもう一段冗長にする必要があります。2 つの基底を分けた理由はこの差を見せることです。

制御として次の 3 つを確かめました。

1. `PayGw` の `estimate` を消すと、稼働率は `not decided (no figure for PayGw)` になります。
2. プライマリ `Db1` の `mtbf` と `mttr` を消して `estimate` を与えると、稼働率は出て、SLO 判定は `not decided (FailoverRateMissing)` になります。`estimate` も消すと、先に `not decided (no figure for Db1)` になります。
3. `requires` の閉路は `RequiresCycle: A -> B -> A` を出し、終了コード 1 で止まります。
