# 時相性質の検査

<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->
<!-- constrained-by ./roadmap.md#共通の形 -->

[design.md](./design.md) の検査は、障害の組み合わせを静的に扱います。どの障害集合でサービスが止まるかには答えますが、障害のあとに何が起きるかには答えません。この文書は、障害、修理、フェイルオーバーを状態遷移系として扱い、その上の性質をネイティブの探索器で検査する設計を定めます。探索のアルゴリズムは rdra-ish の[ネイティブ時相検査](../../rdra-ish-dsl/docs/design/native-temporal-verification.md#liveness-by-fair-components)と同じです。

使い捨ての探索器 [temporal_proto.py](../prototype/temporal_proto.py) がこの文書の意味論を実装しています。P3 の Rust 実装は、この探索器と判定を照合します。

## 静的な検査では答えられない問い

- フェイルオーバーのあと、古いプライマリが復帰すると、書き込みを受ける系が 2 つになるか (スプリットブレイン)。
- 1 つの障害のあと、修理を待たずにフェイルオーバーだけでサービスが戻るか。
- 切り替えの途中で次の障害が起きたとき、サービスは戻るか。

## 遷移系

<!-- constrained-by #静的な検査では答えられない問い -->

### 状態

状態は次の 3 つの組です。

| 変数 | 値 | 初期値 |
|---|---|---|
| `down` | 故障中の基本事象の集合 | 空 |
| `used` | これまでに起きた故障の数。`0` から故障予算 `F` まで | `0` |
| ロールごとの状態 | `mode failover` のロールそれぞれについて、現用系のメンバー、`serving` または `switching`、自分が現用系だと信じているメンバーの集合 `believes` | 現用系は `.primary()`、`serving`、`believes` は `{primary}` |

ノードの稼働は、静的な検査と同じ `Circuit` で評価します。違いは `Gate::Failover` の読み方だけです。静的な検査は `needs` 台以上の稼働で真とします。探索器は、ロールが `serving` で、現用系のメンバーが稼働し、`requires` 先が稼働しているときに真とします。

### 動作

| 動作 | 有効になる条件 | 効果 | 弱公平 |
|---|---|---|---|
| `Fail(e)` | `e` が稼働中で、`used < F`。`.over(level)` があれば `e` はその level のドメイン | `e` を `down` に加え、`used` を 1 増やす | いいえ |
| `Repair(e)` | `e` が故障中 | `e` を `down` から除く | はい。`.without(repair)` のときはいいえ |
| `Detect(r)` | `r` が `serving` で、現用系が稼働していない | `r` を `switching` にする | はい |
| `Resume(r)` | `r` が `switching` で、現用系が稼働している | `r` を `serving` に戻す | はい |
| `Promote(r, m)` | `r` が `switching` で、`m` は現用系でなく、稼働している | 現用系を `m` にし、`serving` にする。`m` を `believes` に加える。`fencing on` なら `believes` を `{m}` にする | はい |
| `StepDown(r, m)` | `m` は `believes` にあり、現用系でなく、稼働している | `m` を `believes` から除く | はい |

`Fail` は故障予算で上限を持ちます。そのため、故障が無限に続く振る舞いはなく、活性の性質が意味を持ちます。故障予算は性質ごとに `.faults(n)` で、全体では `--faults` で決めます。既定は 1 です。

`Resume` と `Promote` は、同じ `switching` の状態でどちらも有効になりえます。この競合が、復帰した古いプライマリと新しいプライマリが両方 `believes` に入る経路です。

## 言語への追加

<!-- constrained-by #遷移系 -->

`mode failover` のロールに節 `fencing on` または `fencing off` を加えます。既定は `off` です。`mode failover` のロールの `needs` は 1 でなければならず、違反は `FailoverNeedsOne` エラーです。

性質は rdra-ish と同じく `property` で宣言し、次の行に形を書きます。

```text
property NoSplitBrain "注文 DB の書き込み先は常に 1 つ"
  single_active(Database)

property CheckoutSelfHeals "1 ゾーンの障害は修理なしで戻る"
  recovers(Checkout).without(repair).over(zone).faults(1)
```

| 形 | 意味 | 種類 |
|---|---|---|
| `single_active(Role)` | どの到達可能な状態でも、`believes` のうち稼働中のメンバーは 1 つ以下 | 安全性 |
| `always(expr)` | どの到達可能な状態でも `expr` が真 | 安全性 |
| `recovers(Node)` | `Node` が停止している状態から、必ず `Node` が稼働する状態に至る。`leads_to(down(Node), up(Node))` と同じ | 活性 |

`expr` は `up(Node)`、`down(Node)`、`not`、`and`、`or` で書きます。

| チェーンメソッド | 意味 |
|---|---|
| `.faults(n)` | 故障予算 `F` を `n` にする |
| `.over(level)` | `Fail` を、その level のドメインに限る |
| `.without(repair)` | `Repair` を弱公平の対象から外す。修理が起きない振る舞いも反例になりうるので、フェイルオーバーだけで戻るかを問う |

## 探索

<!-- constrained-by #遷移系 -->
<!-- constrained-by #言語への追加 -->

探索器は、初期状態から幅優先で到達可能な状態のグラフを作ります。グラフは性質ごとに作ります。故障予算、`.over`、`.without` が状態と公平性を変えるからです。

- 安全性は、条件を破る到達可能な状態を探します。反例は幅優先の親をたどった最短の経路です。
- 活性は rdra-ish と同じ手順で判定します。ゴールが偽の状態の部分グラフ `N` で強連結成分を求めます。次の 2 つを公平な終端とします。1 つは、弱公平な動作が 1 つも有効でない状態です。もう 1 つは、成分内のどの弱公平な動作についても、その動作の辺が成分内にあるか、その動作が無効な状態が成分内にある、という成分です。`N` の中で公平な終端へ後ろ向きにたどれる状態のうち、トリガーが真の状態があれば反例です。
- 反例の活性の経路は、前置き、橋、ループの 3 つで出します。出力の前に、`moves` で再生して、式を破ることとループの公平性を確かめます。確かめられない反例はツールの不具合として扱い、判定にしません。
- 状態数が上限 `--state-cap` に達したグラフでは、反例があれば判定し、なければ `not decided` を返します。

## 正しさの確かめ方

<!-- constrained-by #探索 -->

- 反例は自分で自分を確かめます。間違った `met` だけが検査の対象です。
- 小さなモデルについて、Rust の探索器と [temporal_proto.py](../prototype/temporal_proto.py) の判定を照合します。
- 静的な検査との照合を行います。すべてのフェイルオーバーロールが稼働中のどのメンバーにも昇格できるモデルでは、`recovers(S).without(repair).over(L).faults(n)` は `tolerates(S, n).over(L)` と同じ判定になるはずです。ランダムなモデルでこの一致を確かめます。

## プロトタイプの結果

<!-- derived-from #探索 -->

`python3 -I prototype/temporal_proto.py <file>` で再現できます。サンプルは `prototype/temporal-samples/` にあり、P3 で `samples/` に移します。

| サンプル | 性質 | 状態数 | 判定 |
|---|---|---|---|
| failover | `single_active(Database)` | 13 | unmet。`Fail(Az1)`、`Detect(Database)`、`Repair(Az1)`、`Promote(Database,Db2)` |
| failover | `recovers(Orders).without(repair).faults(1)` | 13 | met |
| failover-fenced | `single_active(Database)` | 12 | met |
| failover-fenced | `recovers(Orders).without(repair).faults(1)` | 12 | met |
| checkout | `recovers(Checkout).without(repair).over(zone).faults(1)` | 8 | unmet。`Fail(Az1)` のあと、フェイルオーバーしても `NatA` が戻らない |
| checkout-fixed | `recovers(Checkout).without(repair).over(zone).faults(1)` | 8 | met |

checkout と checkout-fixed の `recovers` の判定は、静的な `tolerates(Checkout, 1).over(zone)` の判定と一致します。`.over(zone)` を外すと、checkout-fixed も `Fail(Dns)` で unmet になります。`Dns` は単一障害点なので、これは正しい判定です。

failover の反例は、`Detect` のあとに古いプライマリが修理され、`Resume` より先に `Promote` が起きる経路です。`fencing on` にすると、`Promote` が古いプライマリを `believes` から外すので、この経路は消えます。

## 範囲外

- ネットワーク分断。監視系から見えないが稼働しているプライマリは、まだ表せません。表すには、監視系と各メンバーの間の到達性を基本事象として持つ必要があります。
- 時間の長さ。検知の遅れや RTO は、遷移系では順序としてしか現れません。停止時間の長さは静的な検査のフェイルオーバー項が扱います。
- 強公平。rdra-ish と同じく弱公平だけを扱います。
- 対称性による状態削減。
