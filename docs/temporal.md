# 時相性質の検査

<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->
<!-- constrained-by ./roadmap.md#共通の形 -->

[design.md](./design.md) の検査は、障害の組み合わせを静的に扱います。どの障害集合でサービスが止まるかには答えますが、障害のあとに何が起きるかには答えません。この文書は、障害、修理、フェイルオーバーを状態遷移系として扱い、その上の性質をネイティブの探索器で検査する設計を定めます。探索のアルゴリズムは rdra-ish の[ネイティブ時相検査](../../rdra-ish-dsl/docs/design/native-temporal-verification.md#liveness-by-fair-components)と同じです。

使い捨ての探索器 [temporal_proto.py](../prototype/temporal_proto.py) がこの文書の意味論を実装しています。P3 の Rust 実装 (`crates/infracle-core/src/temporal/`) は、この探索器と判定、状態数、最短の経路が一致します。

## 静的な検査では答えられない問い

- 書き込みを受ける系が 2 つになるか (スプリットブレイン)。原因は 2 つあります。1 つは、故障した古いプライマリが修理されて戻る場合です。もう 1 つは、ネットワーク分断で、監視系から見えないプライマリが動き続ける場合です。
- 1 つの障害のあと、修理を待たずにフェイルオーバーだけでサービスが戻るか。
- 切り替えの途中で次の障害が起きたとき、サービスは戻るか。

## 遷移系

<!-- constrained-by #静的な検査では答えられない問い -->

### 状態

状態は次の 3 つの組です。

| 変数 | 値 | 初期値 |
|---|---|---|
| `down` | 故障中の基本事象の集合。静的な検査の基本事象に、フェイルオーバーロールのメンバーごとの分断事象 `Isolate:m` を加える | 空 |
| `used` | これまでに起きた故障の数。`0` から故障予算 `F` まで | `0` |
| ロールごとの状態 | `mode: "failover"` のロールそれぞれについて、現用系のメンバー、`serving` または `switching`、自分が現用系だと信じているメンバーの集合 `believes` | 現用系は `primary` を付けたメンバー、`serving`、`believes` は `{primary}` |

分断事象 `Isolate:m` が故障中のとき、メンバー `m` は動き続けますが、監視系からは見えません。メンバーが稼働していて、その分断事象が故障中でないとき、メンバーは「見える」とします。

ノードの稼働は、静的な検査と同じ `Circuit` で評価します。基底は `estimate`、依存は hard だけで、`--basis` に関係なく固定です。`sla` 基底は契約を持つロールを 1 つの基本事象に畳み、`Gate::Failover` を持たないからです。違いは `Gate::Failover` の読み方だけです。静的な検査は `needs` 台以上の稼働で真とします。探索器は、ロールが `serving` で、現用系のメンバーが稼働し、`requires` 先が稼働しているときに真とします。

### 動作

| 動作 | 有効になる条件 | 効果 | 弱公平 |
|---|---|---|---|
| `Fail(e)` | `e` が `down` になく、`used < F`。`.over("level")` があれば `e` はその level のドメイン。`.over("partition")` なら `e` は分断事象 | `e` を `down` に加え、`used` を 1 増やす | いいえ |
| `Repair(e)` | `e` が故障中 | `e` を `down` から除く | いいえ |
| `Detect(r)` | `r` が `serving` で、現用系が見えない | `r` を `switching` にする | はい |
| `Resume(r)` | `r` が `switching` で、現用系が見える | `r` を `serving` に戻す | はい |
| `Promote(r, m)` | `r` が `switching` で、`m` は現用系でなく、見える | 現用系を `m` にし、`serving` にする。`m` を `believes` に加える。`fencing: true` なら `believes` を `{m}` にする | はい |
| `StepDown(r, m)` | `m` は `believes` にあり、現用系でなく、見える | `m` を `believes` から除く | はい |

`Repair` は弱公平としません。`Fail` に上限があるので、`Repair` を弱公平にすると、冗長性がなくても、どのノードもいずれ修理されて戻ります。それでは `recovers` がほとんどのモデルで成り立ち、フェイルオーバーだけで戻るかを問えません。公平性は活性の判定だけに使うので、安全性の到達可能な状態は変わりません。`.without(repair)` は言語にありません。

`Fail` は故障予算で上限を持ちます。そのため、故障が無限に続く振る舞いはなく、活性の性質が意味を持ちます。故障予算は性質ごとに `.faults(n)` で、全体では `--faults` で決めます。既定は 1 です。

スプリットブレインには 2 つの経路があります。

- 分断の経路。`Isolate:m` で現用系が見えなくなり、`Detect` と `Promote` が起きます。古いプライマリは動き続け、`believes` に残ります。
- 修理の経路。`Resume` と `Promote` は、同じ `switching` の状態でどちらも有効になりえます。古いプライマリが修理されたあとに `Promote` が先に起きると、両方が `believes` に入ります。

`fencing: true` は、昇格のときに古いプライマリを確実に止められることを表します。分断の最中でも止められる必要があります。クラウドの API による停止や、ストレージ側での書き込み遮断がこれにあたります。フェンシングの指示が分断された同じネットワークを通るなら、`fencing: true` と書いてはいけません。

## 言語への追加

<!-- constrained-by #遷移系 -->

`mode: "failover"` のロールに項目 `fencing: true` または `fencing: false` を加えます。既定は `false` です。`mode: "failover"` でないロールの `fencing` は `InvalidClause` です。階層名 `"partition"` は `.over("partition")` のために予約し、`interface` の `level` には使えません。`mode: "failover"` のロールの `needs` は 1 でなければならず、違反は `FailoverNeedsOne` エラーです。

性質は型 `Property` の `const` で宣言し、`holds` に形を書きます。

```text
const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ", holds: singleActive(Database) }

const CheckoutSelfHeals: Property = { label: "1 ゾーンの障害は修理なしで戻る",
  holds: recovers(Checkout).over("zone").faults(1) }
```

| 形 | 意味 | 種類 |
|---|---|---|
| `singleActive(Role)` | どの到達可能な状態でも、`believes` のうち稼働中のメンバーは 1 つ以下。分断で見えないメンバーも数える | 安全性 |
| `always(expr)` | どの到達可能な状態でも `expr` が真 | 安全性 |
| `recovers(Node)` | `Node` が停止している状態から、修理なしで、必ず `Node` が稼働する状態に至る。`Repair` を弱公平としない `leads_to(down(Node), up(Node))` と同じ | 活性 |

`expr` は `up(Node)`、`down(Node)`、`not`、`and`、`or` で書きます。

| チェーンメソッド | 意味 |
|---|---|
| `.faults(n)` | 故障予算 `F` を `n` にする |
| `.over("level")` | `Fail` を、その level のドメインに限る。`.over("partition")` は分断事象に限る |

## 探索

<!-- constrained-by #遷移系 -->
<!-- constrained-by #言語への追加 -->

探索器は、初期状態から幅優先で到達可能な状態のグラフを作ります。グラフは性質ごとに作ります。故障予算と `.over` が状態を変えるからです。

- 安全性は、条件を破る到達可能な状態を探します。反例は幅優先の親をたどった最短の経路です。
- 活性は rdra-ish と同じ手順で判定します。ゴールが偽の状態の部分グラフ `N` で強連結成分を求めます。次の 2 つを公平な終端とします。1 つは、弱公平な動作が 1 つも有効でない状態です。もう 1 つは、成分内のどの弱公平な動作についても、その動作の辺が成分内にあるか、その動作が無効な状態が成分内にある、という成分です。`N` の中で公平な終端へ後ろ向きにたどれる状態のうち、トリガーが真の状態があれば反例です。
- 反例の活性の経路は、前置き、橋、ループの 3 つで出します。出力の前に、`moves` で再生して、式を破ることとループの公平性を確かめます。確かめられない反例はツールの不具合として扱い、判定にしません。
- 状態数が上限 `--state-cap` に達したグラフでは、反例があれば判定し、なければ `not decided` を返します。新しい状態が上限を 1 つ超えるときに探索を打ち切るので、ちょうど上限と同じ数で終わるグラフは完全です。打ち切ったグラフの活性では、すべての動作を記録できていない状態を、公平な終端にも公平な成分にも数えません。そのため、見つかった反例は本物です。

この遷移系の到達可能グラフには閉路がありません。`Fail` は使った故障の数を増やし、`Repair` は `down` を減らします。この 2 つが起きない間は `down` が変わらないので、ロールは `Detect`、`Promote` または `Resume` のあとに、`Detect` へ戻れません。別のフェイルオーバーロールに依存するロールも、依存の下にあるロールが先に進むだけで、同じ状態には戻りません。そのため公平な成分は現れず、活性の反例のループは常に空で、反例は停止で終わります。強連結成分と公平な成分の手順は、閉路を持つ遷移系のために実装し、合成した系でテストしています。

## 正しさの確かめ方

<!-- constrained-by #探索 -->

- 反例は自分で自分を確かめます。間違った `met` だけが検査の対象です。自己検査が間違った反例を退けることは、公平な証人を落としたループと、公平な動作が有効なままの停止で確かめます。
- `samples/failover/` のサンプルのうち、プロトタイプが読める 6 つを、故障予算 1 と 2 で、判定、状態数、最短の経路について [temporal_proto.py](../prototype/temporal_proto.py) と照合します (`crates/infracle-cli/tests/oracle.rs`)。`always` はプロトタイプにないので、このテストの対象外です。
- 静的な検査との照合を行います。すべてのフェイルオーバーロールが稼働中のどのメンバーにも昇格できるモデルでは、`recovers(S).over("L").faults(n)` は `tolerates(S, n).over("L")` と同じ判定になります。シード付きの 400 個のランダムなモデルで、n が 1 と 2 のこの一致を確かめます (`crates/infracle-core/tests/cross_check.rs`)。

## プロトタイプの結果

<!-- derived-from #探索 -->

`python3 -I prototype/temporal_proto.py samples/failover/<file>.infra` で再現できます。`infracle verify` も、同じ判定と状態数を出します。サンプルは `samples/failover/` にあります。

| サンプル | 性質 | 状態数 | 判定 |
|---|---|---|---|
| failover | `singleActive(Database)` | 17 | unmet。`Fail(Isolate:Db1)`、`Detect(Database)`、`Promote(Database,Db2)` |
| failover | `recovers(Orders).faults(1)` | 17 | met |
| failover-fenced | `singleActive(Database)` | 16 | met |
| failover-fenced | `recovers(Orders).faults(1)` | 16 | met |
| failover-partition-unfenced | `singleActive(Database).over("partition")` | 9 | unmet。`Fail(Isolate:Db1)`、`Detect(Database)`、`Promote(Database,Db2)` |
| failover-partition-unfenced | `singleActive(Database).over("zone")` | 9 | unmet。`Fail(Az1)`、`Detect(Database)`、`Repair(Az1)`、`Promote(Database,Db2)` |
| failover-partition | `singleActive(Database).over("partition")` | 8 | met |
| failover-partition | `singleActive(Database).over("zone")` | 8 | met |
| failover-checkout | `recovers(Checkout).over("zone").faults(1)` | 8 | unmet。`Fail(Az1)` のあと、フェイルオーバーしても `NatA` が戻らない |
| failover-checkout-fixed | `recovers(Checkout).over("zone").faults(1)` | 8 | met |

failover-checkout と failover-checkout-fixed の `recovers` の判定は、静的な `tolerates(Checkout, 1).over("zone")` の判定と一致します。`.over("zone")` を外すと、failover-checkout-fixed も `Fail(Dns)` で unmet になります。`Dns` は単一障害点なので、これは正しい判定です。

failover-partition-unfenced は、分断の経路と修理の経路の両方の反例を出します。`fencing: true` にすると、`Promote` が古いプライマリを `believes` から外すので、どちらの経路も消えます。

## 範囲外

- 部分的な分断。分断事象は「監視系からメンバーが見えない」の 1 種類だけです。クライアントの一部からだけ見える、レプリケーションだけが切れる、といった分断はまだ表せません。
- 時間の長さ。検知の遅れや RTO は、遷移系では順序としてしか現れません。停止時間の長さは静的な検査のフェイルオーバー項が扱います。
- 強公平。rdra-ish と同じく弱公平だけを扱います。
- 対称性による状態削減。
