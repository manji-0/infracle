# infracle の主要な機能の意味論

<!-- derived-from ./roadmap.md#fd-主要な機能の意味論の文書 -->
<!-- constrained-by ../proofs/lean/README.md -->

この文書は、infracle の各コマンドとアサーションの判定が、モデルの上で何を意味するかを数式で定めます。機能ごとに次の 4 項目を書きます。

- **定義。** モデルの上の数式による意味です。
- **手順と頼る性質。** 実装の計算の手順と、その手順が正しいために要る性質です。
- **実装。** `file:line` と関数名です。行番号は `fcfc5a3` のものです。リファクタ (F1、F3、F5) で行は動くので、関数名で探してください。
- **確かめと未証明のこと。** 独立した確かめ (試作との照合、性質テスト、Lean の定理) と、まだ証明していないことです。

「証明済み」と書くのは、`proofs/lean` の定理があるものだけです。ランダムなモデルのテストは「確かめた」と書きます。テストは反例がないことを示すだけで、証明ではありません。パスは、断りがなければ `crates/infracle-core/src/` からの相対パスです。

## 記法

<!-- derived-from ./design.md#意味論の核-基本事象と構造関数 -->

- `E` は基本事象の有限集合です。ドメイン、コンポーネント、ネットワーク (自身の数値を持つもの)、回線が 1 つずつ基本事象になります。`--basis sla` では `sla` を持つロールも基本事象です。
- `F ⊆ E` は故障集合です。`F` の事象が故障し、ほかは稼働しています。
- `up(n, F)` は、故障集合 `F` の下でノード `n` が稼働するかを返す真偽です。これが構造関数です。
- `p_e` は事象 `e` が稼働している確率です。事象は互いに独立とします。
- 時間は有理数の時間 (hours) です。`Never` は、どの時刻よりも大きい値です。
- ここに挙げた記号のほかは、節ごとに定めます。設計の文書の記法に合わせたので、同じ文字が節によって別のものを指します。たとえば `F` は、時相性質の節では故障予算、停止の頻度の節では構造による停止の頻度です。

## 構造関数

<!-- derived-from ./design.md#意味論の核-基本事象と構造関数 -->
<!-- derived-from ./design.md#slaslo見積もりの区別 -->
<!-- derived-from ../proofs/lean/README.md#構造関数 -->

**定義。** モデルを、基本事象を葉に持つゲートの有向非巡回グラフ (`Circuit`) に変え、`up(n, F)` をゲートの評価で定めます。ゲートは 4 種類です。

| ゲート | 真になる条件 |
|---|---|
| `Event(e)` | `e ∉ F` |
| `And(gs)` | `gs` のすべてが真。`gs` が空なら真 |
| `AtLeast { k, of }` | `of` のうち `k` 個以上が真 |
| `Failover { role, k, members, primary }` | 静的な読みでは、`members` のうち `k` 個以上が真 (`AtLeast { k, of: members }` と同じ) |

ノードは次のゲートになります。

- ドメインは、自身の `Event` と、`in` の親ドメインの `And` です。
- コンポーネントは、自身の `Event`、`in` のドメイン、`requires` の先の `And` です。
- ロールは、メンバーの `AtLeast { k: needs }` か `Failover` と、`requires` の先の `And` です。`mode: "failover"` のロールが `Failover` です。`replicas: R` のロールは、単位の `AtLeast { k: u - (R - needs) }` です。単位は、`spreadOver` の階層のドメインごとのメンバーの `And` か、メンバーそのもので、`u` は単位の数です ([replicas.md](./replicas.md#稼働の条件))。新しいゲートはありません。
- サービスは、`requires` の先の `And` です。
- ネットワーク、回線、接続 (`Flow`) は[ネットワークの経路と到達](#ネットワークの経路と到達)に書きます。

回路は、基底ごとに 1 つ作ります。読み方は評価のときに `Mode` で選びます (Lean の `Mode.core` と `Mode.full`)。

- `And` の辺は soft かどうかを持ちます。猶予のある依存 `soft(X, g)` は、`X` への soft の辺と、`X@g` への hard の辺の 2 本です。`X@g` は、`maxRepair` が `g` 以下の事象のゲートを、常に稼働する空の `And` に置き換えた `X` の写しで、その中の猶予は `max(t, g)` で読みます ([delayed.md](./delayed.md#稼働の条件))。新しいゲートはありません。`AtLeast` と `Failover` は余裕の台数 `spare` を持ちます。`spare` は、ロールの `degradedBelow: m` から `m - needs` として決まり、項目がなければ 0 です。同じ目標への辺が hard と soft の両方にあれば、hard の 1 本にまとめます。
- `Mode::Core` は soft の辺を読まず、`AtLeast` に `k` 台を求めます。`Mode::Full` は soft の辺も hard と同じに読み、`k + spare` 台を求めます。
- `Basis::Sla` では、`sla` を持つコンポーネント、ロール、ネットワーク、回線を畳みます。コンポーネントは自身の `Event` と `requires` だけになり、配置のドメインを外します。ロールはメンバーの代わりに 1 つの `Event` (ロールの事象) になります。`requires` の先は外しません。
- 同じ形のゲートは 1 つにまとめます。共有された依存は 1 つのゲートを指すので、2 回数えません。

`Failover` の静的な読みは `AtLeast { k: needs, spare }` と同じです。`FailoverNeedsOne` の検査があるので、`needs` は常に 1 です。k はゲート自身が持ちます (`Failover { k, .. }`)。`role` と `primary` は、`RoleOverride` と時相の検査、切替の計算だけが読みます。Lean では `Gate.failover_static` が、この同じ読みを構造関数とレベルの両方について証明します。時相の検査だけが、この読みを状態で置き換えます ([時相性質](#時相性質))。

**手順と頼る性質。** `Circuit::eval` は、`Mode` の読み方でゲートをメモ付きで再帰的に評価します。どのゲートも入力について単調なので、構造関数は `F` について単調です。`F ⊆ G` で `up(n, G)` なら `up(n, F)` です。単調性は、カットセット、`tolerates`、RTO の挟み込み、重要度が 0 以上であることの前提です。

**実装。**

- ゲートの型: `circuit.rs:81` `Gate`
- 評価: `circuit.rs:184` `Circuit::eval`、`circuit.rs:195` `eval_in`。`Failover` の静的な読みは `circuit.rs:195` `eval_in` の中で、k はゲートの `k` を使う
- 作り方: `circuit.rs:493` `Builder::at`。soft と猶予の扱いは `circuit.rs:440` `deps`、畳み方は `circuit.rs:339` `covered_by_contract` と `circuit.rs:489` `collapsed`
- BDD への変換: `bdd.rs:174` `Bdd::from_gate`。`Failover` を `bdd.rs:179` `build` の中で `AtLeast` と同じく `k` 個以上として作る

**確かめと未証明のこと。**

- 証明済み: Lean の `Circuit.sf_mono` (構造関数の単調性) と `Circuit.stops_upward_closed` (止める集合の上方閉包)。どちらも Lean の `Circuit` についての定理です。F3 で Lean の `Circuit` に `Failover` ゲートを足し、静的に読むと `atLeast k 0` と同じであること (`Gate.failover_static`) を示しました。両方の定理は `Failover` を含む回路で成り立ちます。
- Rust の `Circuit` と Lean の `Circuit` が同じ意味であることは、証明していません。ゲートの対応は [README](../proofs/lean/README.md#設計のノードとゲートの対応) の文章だけです。F3 で `Failover` が k を持つようになり、Rust と Lean のゲートは 1 対 1 に並びます。
- モデルから回路を作る変換 (名前解決、`--basis sla` の畳み方) は、定義も証明もしていません。
- BDD と回路の一致は、`analysis.rs:1162` `the_bdd_agrees_with_the_circuit_on_every_failure_set` が、1 つのサンプル (`checkout-fixed.infra`) のすべての故障集合で、両方の基底について確かめます。ほかのモデルでは確かめていません。

## 稼働率と SLO の判定

<!-- derived-from ./design.md#avail-想定稼働率と-slo-判定 -->
<!-- derived-from ./outage.md#確率の基底 -->

**定義。** サービス `S` の稼働率は次の値です。

```text
A(S) = Σ_{F ⊆ E} [up(S, F)] × Π_{e ∈ F} (1 - p_e) × Π_{e ∉ F} p_e
```

`p_e` は基底で決まります。

- `--basis estimate`: `estimate`。なければ `mtbf / (mtbf + mttr)`。どちらもなければ未定です。
- `--basis sla`: `sla`。なければ未定です。

サービスの台 (回路が依存する基本事象) に未定の事象があれば、稼働率は `not decided` (`NoFigure`) です。1.0 とはみなしません。`full` の行は、同じ式を `SoftAsHard` の回路で求めた値で、縮退していない確率です。

フェイルオーバー項 `U_sw` は次の和です。

```text
U_sw(S)   = Σ_{r ∈ R(S)} f_r(S) × switchover_r
f_r(S)    = Σ_{e ∈ D(r)} w_e × Pr_F[ up(P_r, F) ∧ ¬up(P_r, F ∪ {e}) ∧ up(S, F ∪ {e}) ]
w_e       = p_e / mtbf_e
```

- `R(S)` は、`S` の hard の回路が通る `Failover` ゲートのロールです。`switchover` を持たないロールは数えません。
- `P_r` はロール `r` のプライマリです。`Pr_F` は、`e` 以外の事象の故障集合 `F` についての確率で、各事象は `p` で稼働します。
- `f_r(S)` は切り替えの頻度です。各事象を、稼働から故障へ `1 / mtbf`、故障から稼働へ `1 / mttr` で移る 2 状態の連鎖とみなします。`f_r(S)` は、事象 1 つの故障でプライマリが稼働から停止へ移り、`S` は稼働したままの遷移の頻度です。`w_e` は `e` が稼働している確率と故障率の積で、`e` が壊れる頻度です。
- `D(r)` は、プライマリの台の事象のうち、確率の中の条件を満たす `F` があるものです。`{e}` だけでプライマリを止める事象のほかに、ほかの事象の故障と組んで止める事象も入ります。
- `D(r)` の事象に `mtbf` がなければ、項は `not decided` (`FailoverRateMissing`) です。部分和は使いません。
- `R(S)` が空でなく、`S` の台に `p` が未定の事象があれば、項は稼働率と同じ `not decided` (`NoFigure`) です。
- `p` は稼働率と同じ基底の値です。`--basis estimate` で `estimate` を持つ事象は、`w_e = estimate / mtbf` です。`estimate` を持たなければ `w_e = 1 / (mtbf + mttr)` で、[停止の頻度](#停止の頻度)の `w_e` と同じです。

SLO の判定は、不稼働率 `U = (1 - A(S)) + U_sw(S)` を有理数で `1 - slo` と比べます。

| 条件 | 判定 |
|---|---|
| `A` か `U_sw` が `not decided` | `not decided` |
| `U ≤ 1 - slo` | met |
| それ以外 | unmet (`ExceedsBudget`) |

**手順と頼る性質。** hard の回路を BDD に変え、BDD の各節点で `p × P(hi) + (1 - p) × P(lo)` を有理数で計算します。この計算が `A(S)` に等しいのは、次の 2 つが成り立つときです。

- BDD が回路と同じ関数を表す。
- 基本事象が独立である。

独立性はモデルの仮定です。障害ドメインを基本事象にすることで、仮定を現実に近づけます。

フェイルオーバー項の頻度 `f_r(S)` は、`p = q` (`q_e = mtbf_e / (mtbf_e + mttr_e)`) のとき、同じ仮定の下で上の連鎖の遷移の頻度に等しい値です。連鎖の定常分布は事象ごとの `q` の積なので、状態 `x` から `e` が壊れる遷移の頻度は `P(x) × (1 / mtbf_e)` です。`e` の状態について和をとると、`e` が稼働している確率 `q_e` が `w_e` に入ります。`estimate` を持つ事象では、稼働している確率を `estimate` に置き換えた値です。BDD では次のように求めます。

- サービスとプライマリを 1 つの BDD に作り、`e` を固定した関数を `Bdd::restrict` で作ります。
- 確率は `Pr[P_r(e 稼働) ∧ S(e 故障)] - Pr[P_r(e 故障) ∧ S(e 故障)]` です。構造関数が単調なので、`P_r(e 故障)` なら `P_r(e 稼働)` です。差は、`e` だけがプライマリを止めて `S` が稼働したままの確率です。
- 2 つの関数が BDD として同じなら、その事象は `D(r)` に入りません。BDD は既約なので、同じ関数は同じ節点になります。

`U_sw` は、切り替えの回数に `switchover` を掛けた 1 次の近似です。切り替えの最中に起きる故障と、切り替えが重なることを無視します。1 つの遷移が 2 つのロールのプライマリを止めれば、2 回数えます。切り替えの遷移ではサービスが稼働したままなので、`1 - A(S)` が数える停止とは重なりません。

**実装。**

- 確率: `analysis.rs:493` `p_up`、`analysis.rs:518` `exact`、`bdd.rs:316` `Bdd::probability`
- フェイルオーバー項: `analysis.rs:540` `failover_term`、`analysis.rs:573` `failover_rows`、`bdd.rs:134` `restrict`
- 判定: `analysis.rs:626` `avail` (比較もこの中)

**確かめと未証明のこと。**

- 稼働率の値は、`prototype/infracle_proto.py` が全状態の列挙で独立に求め、`crates/infracle-cli/tests/oracle.rs` が `verify` の出力と照合します。対象はサンプルです。
- BDD の作り方と確率の計算の正しさは、証明していません。BDD と回路の一致は 1 つのサンプルだけで確かめています ([構造関数](#構造関数))。
- 切り替えの頻度は、`crates/infracle-core/tests/outage.rs` の `the_outage_frequencies_are_the_transition_frequencies_on_random_models` が、300 個のランダムなモデルで、全状態の遷移の数え上げに有理数として一致することを確かめます。このテストのモデルは `estimate` を持たないので、`p = q` の場合だけです。`estimate` を持つ場合は、同じファイルの `avail_weighs_switchovers_with_the_basis_and_outages_with_the_rates` が 1 つのモデルで、`avail` の項が `estimate` を使い、停止の頻度は使わないことを確かめます。
- `prototype/outage_proto.py` が、閉じた式と遷移の数え上げの一致を 300 個のランダムなモデルで確かめ、連鎖の時間を進めるシミュレーションとも照らします。シミュレーションは、積の形の定常分布を仮定しない独立な確かめです。
- `U_sw` が 1 次の近似としてどれだけ正確か (切り替えの最中の故障を無視してよいか) は、確かめていません。

## カットセットと tolerates

<!-- derived-from ./design.md#cuts-最小カットセット -->
<!-- derived-from ./design.md#survives-と-tolerates -->
<!-- derived-from ../proofs/lean/README.md#最小カットセット列挙への使い方 -->

**定義。** 候補の事象の集合を `C` とします。`cuts` では `C` はサービスの台です。`tolerates(S, n).over("L")` では、台のうち `level` が `L` のドメインだけです。述語を `stops(X) = ¬up(S, X)` とし、hard の回路 (`Mode::Core`) で評価します。`tolerates(S, n).fullyUp()` だけは、述語を `stops_full(X) = ¬up_full(S, X)` とし、`Mode::Full` の回路で評価します。`Mode::Full` は soft の辺を読み、`degradedBelow` のロールに `k + spare` 台を求めます。候補 `C` は、その回路の台です。

- 最小カットセットは、`stops(X)` を満たし、どの真部分集合も `stops` を満たさない `X ⊆ C` です。
- `cuts` は、大きさ `--max-cut` (既定 3) 以下の最小カットセットを、大きさの順、同じ大きさでは名前の順に出します。
- `tolerates(S, n)` は、大きさ `n` 以下の最小カットセットがないときに met です。unmet の反例は、`cuts` と同じ順に並べた最小カットセットの先頭 (最小の大きさで名前の順の先頭) です。
- `tolerates(S, n).fullyUp()` は、`stops_full` を満たす大きさ `n` 以下の最小カットセットがないときに met です。反例の出し方は同じです。`stops_full` も単調です。Lean の `level_eq_up_iff` により、`stops_full(X)` は、`X` を故障させたときの `survives` のレベルが `up` でないことと同じです。そのため、`tolerates(S, n).fullyUp()` の met は「`n` 個以下を故障させても、サービスは `up` のままである」と同じです。

`|X| ≤ n` で `stops(X)` を満たす `X` があれば、その部分集合に最小カットセットがあり、大きさは `n` 以下です。そのため、`tolerates` の met は「`C` から `n` 個以下を選んで故障させても、サービスは止まらない」と同じです。

**手順と頼る性質。** 組み合わせは試しません。サービスの構造関数の BDD を根からたどり、最小カットセットを取り出します。BDD の変数は、事象が稼働しているときに真です。ノード `v` の事象を `e`、`e` が稼働する枝を `hi`、故障する枝を `lo` とします。大きさ `b` 以下の最小カットセットの族 `M(v, b)` を、次の再帰で求めます。

- `M(偽, b) = {∅}`、`M(真, b) = {}` です。`stops(∅)` が真なら、空集合だけが返ります。
- `e` が候補 `C` にないか `b = 0` なら、`M(v, b) = M(hi, b)` です。候補にない事象は、稼働したままとします。
- それ以外では、`M(v, b) = M(hi, b) ∪ { {e} ∪ X : X ∈ M(lo, b - 1)、かつ M(hi, b) のどの集合も X に含まれない }` です。

`e` を含まないカットセットは、`hi` の枝だけで決まります。`e` を含むものは、`lo` の枝のカットセットに `e` を足したものです。`{e} ∪ X` の真部分集合のうち `e` を含まないものは `X` の部分集合です。そのため、`hi` の族のどの集合も `X` に含まれなければ、`{e} ∪ X` は最小です。大きさの上限 `b` は `lo` へ下りるたびに 1 減るので、どの族も上限を超える集合を持ちません。族は (ノード、残りの大きさ) の組でメモします。取り出したあとで、各集合を名前の順に、族を大きさの順、同じ大きさでは名前の順に並べます。この順は、以前の組み合わせの列挙 (`minimal_sets`) の順と同じです。

- 頼る性質は、止める関数が単調であること (`stops_upward_closed`) です。BDD の言葉では、すべてのノードで `lo ⇒ hi` です。事象を 1 つ多く故障させても、止まったサービスが稼働に戻ることはありません。再帰の各段は、`hi` の族の集合が `X` に含まれるかを族そのもので調べ、`hi` の枝の評価では代えません。そのため、取り出しが最小の集合をちょうど返すことには単調性は要りません。単調性は、結果を止め方の完全な記述として読むために要ります。
- 単調なら、止める故障集合の全体は、最小カットセットの上位集合の全体と一致します。`cuts` の一覧は、この意味で止め方の完全な記述です。
- 手間は、BDD のノードの数と族の大きさで決まり、`|C|` 個から `k` 個を選ぶ組み合わせの数にはよりません。`X` に含まれる集合が族にあるかは、`X` の部分集合の数が族の大きさ以下なら部分集合をハッシュで引き、そうでなければ族をなめて調べます。族の大きさに上限は設けません。BDD が上限の節点数を超えると `not decided` (`BddCapExceeded`) です。

**実装。**

- 取り出し: `bdd.rs:245` `minimal_false_sets`。再帰は `bdd.rs:256` `false_sets`、含む集合の判定は `bdd.rs:350` `has_subset_in`
- 名前の順への対応と並べ替え: `analysis.rs:752` `cut_sets`
- `cuts`: `analysis.rs:778` `Analysis::cuts`
- `tolerates`: `analysis.rs:958` `assertion` の中 (`Assertion::Tolerates` の腕)。候補の絞り込みは `analysis.rs:958` `assertion` の中
- `.fullyUp()` の `tolerates`: 同じ腕が `cut_sets` に `Mode::Full` を渡します。レベルが `up` であることは、`Circuit.level_eq_up_iff` のとおり `Mode::Full` の構造関数と同じなので、別の手順は要りません
- 侵害耐性の最小集合は、組み合わせを列挙する `minimal.rs:10` `minimal_sets` のままです。カットセットでは、`minimal_sets` はテストの照合の相手です。

**確かめと未証明のこと。**

- 証明済み: `Circuit.stops_upward_closed`。
- 証明済み: `Minimal.mem_minimalSets`。`minimal_sets` と同じ形の Lean の手順は、大きさ `k` 以下の最小集合をちょうど返す。`stops` が単調であることは仮定しない。`Minimal.exists_small_iff` は、大きさ `n` 以下の集合が結果にないことと、大きさ `n` 以下で `stops` を満たす集合がないことの同値で、`tolerates` の met の根拠になる。`Minimal.pred_iff_covered` は、`stops` が上に閉じていれば、結果が止める集合の全体を表すことを示す ([Lean の README](../proofs/lean/README.md#最小集合の列挙))。カットセットは今は BDD から取り出すので、これらの定理は照合の相手 `minimal_sets` についてのものです。
- 証明済み: `CutTree.mem_minsol`。決定木 (共有のない BDD) から取り出す再帰 `minsol` は、どの道でも同じ事象を 2 回調べない木について、大きさ `k` 以下の最小集合をちょうど返す。仕様は `Minimal.IsMinimal` で、`minimal_sets` と同じ集合になる (`CutTree.mem_minsol_iff_mem_minimalSets`)。`stops` が単調であることは仮定しない。`CutTree.exists_small_iff` が `tolerates` の met の根拠を、単調なときの `CutTree.pred_iff_covered` が結果の読み方を、それぞれ再帰の答えに移す。節の共有、(節、残りの大きさ) のメモ、BDD が `stops` を表すこと、変数と事象の対応は証明していない ([Lean の README](../proofs/lean/README.md#決定木からの取り出し))。
- Rust との照合: `bdd.rs` の `false_sets_are_the_minimal_sets_of_the_circuit` が、400 個のランダムな回路 (フェイルオーバー、`spare`、soft の辺) のすべてのゲートで、両方の読み方、ランダムな候補とその順、`k` は 0 から事象の数 + 2 まで、取り出しの結果と `minimal_sets` の結果を比べます。`minimal_sets` の述語は BDD ではなく `Circuit::eval` です。含む集合の判定を外すと、このテストは失敗します。
- 単調性の橋: `bdd.rs` の `every_node_of_a_random_circuit_is_monotone` (ランダムな回路のすべてのゲート、両方の読み方) と、`analysis.rs` の `every_bdd_node_of_every_sample_is_monotone` (すべてのサンプルのサービスとフロー、`Core` と `Full`、両方の基底) が、根から届くすべてのノードで `lo ∧ hi = lo` を確かめます。これが、Rust の BDD と Lean の `stops_upward_closed` をつなぐ橋です。
- 作業前のバイナリとの差分: `scripts/sweep-cutsets.py` が、ランダムなモデルとすべてのサンプルで、両方の基底の `cuts --max-cut 1` から `5` と `verify` の出力と終了コードを比べます。ランダムなモデルは `degradedBelow`、soft の依存、契約、`tolerates` の `.over(...)` と `.fullyUp()` を含みます。候補の名前の順と事象の番号の対応は、証明していません。
- 時相の検査との照合: すべてのフェイルオーバーロールが稼働中のどのメンバーにも昇格できるモデルで、`recovers(S).over("L").faults(n)` と `tolerates(S, n).over("L")` が同じ判定になることを、`crates/infracle-core/tests/cross_check.rs` の `recovery_without_repair_is_tolerance_on_random_models` が 400 個のランダムなモデルで確かめます。
- `.fullyUp()` の判定は、`prototype/infracle_proto.py` の別の実装 (`Mode::Full` に当たる `with_soft` の読みの最小カットセットの総当たり) と、`samples/degraded/degraded.infra` で行ごとに照合します (`crates/infracle-cli/tests/oracle.rs`)。プロトタイプは `--basis sla` を照合に使いません。
- `--basis sla` で、注入する事象が契約に畳まれていれば `not decided` (`VacuousUnderSla`) です (`analysis.rs:958` `assertion` の中)。

## 縮退のレベル

<!-- derived-from ./degraded.md#いま縮退をどう出しているか -->
<!-- derived-from ../proofs/lean/README.md#レベル -->

**定義。** `survives(S, Sc)` のレベルは、回路のゲートごとに 3 値のレベルを伝える 1 回の評価で決まります (Lean の `Circuit.level`)。`F` はシナリオで止まる事象です。`fails` と、`corrupts` するロールのすべてのメンバーです。

- 事象は、`F` に入れば `down`、入らなければ `up` です。
- `And` は、辺のレベルの最小です。soft の辺は `down` を `degraded` に上げて渡すので、soft の依存は依存元を `degraded` までしか下げません。
- `AtLeast k spare` は、`up` のメンバーが `k + spare` 台以上なら `up`、`degraded` 以上のメンバーが `k` 台以上なら `degraded`、それ以外は `down` です。`Failover` も同じに読みます。

このレベルは、構造関数の 2 つの読み方と次のように結びつきます。

| レベル | 構造関数 |
|---|---|
| `down` | `Mode::Core` で `up(S, F)` が偽 |
| `degraded` | `Mode::Core` で真、`Mode::Full` で偽 |
| `up` | `Mode::Full` で真 |

`survives` は、`down` のときだけ unmet (`ScenarioDown`) です。`degraded` は met です。`.fullyUp()` を付けた `survives` は、`up` でないときに unmet で、`degraded` の反例は `NotFullyUp` です。`--basis sla` で、検査が `Mode::Full` で読む回路に、`sla` で畳まれ `degradedBelow` が `needs` を超えるロールがあるときは `not decided` (`DegradedBelowUnderSla`) です。畳まれた事象は、メンバーを失う余裕を持たないからです。`.fullyUp()` の検査でも、注入する事象が畳まれていれば `VacuousUnderSla` が先に出ます。

**手順と頼る性質。** `Circuit::level` の 1 回の評価です。`RoleOverride` は受け取りません。時相の探索器がレベルを読まないことを、型で守ります。上の表は Lean の定理 `Circuit.degraded_le_level_iff` (`level >= degraded` と `Mode.core` の構造関数) と `Circuit.level_eq_up_iff` (`level == up` と `Mode.full` の構造関数) です。`spare` が 0 でも正でも成り立ちます。

**実装。**

- レベル: `analysis.rs:798` `level_failing`、ゲートごとの評価は `circuit.rs:236` `Circuit::level`
- `survives`: `analysis.rs:958` `assertion` の中 (`Assertion::Survives` の腕)。止まる事象は `loss.rs:134` `stopped_events`

**確かめと未証明のこと。**

- 証明済み (Lean の定義について): `Circuit.level_mono`、`Circuit.degraded_le_level_iff`、`Circuit.level_eq_up_iff`、`Circuit.level_eq_up_iff_softHard`、`Circuit.level_eq_ite`。
- Rust の `Circuit::level` と Lean の `Circuit.level` が一致することは、上のゲートの対応が文章であるのと同じ理由で、証明していません。ゲートごとに同じ式で写し、Lean の評価器の答えと照らします。`proofs/lean/oracle/level.json` は、シード固定の乱数の回路 300 個に、Lean の実行ファイル `level-oracle` が `Circuit.level` と `Circuit.sf` (`Mode.core`、`Mode.full`) を適用した答えを持ちます。`circuit/level_oracle.rs` のテストが、各回路をテスト専用の `Circuit::from_gates` で Rust の `Circuit` にして、すべてのゲートの `Circuit::level`、`eval(Mode::Core)`、`eval(Mode::Full)` を Lean の答えと照らします。`spare` が正の `atLeast` と `failover`、soft の辺、根のレベルの `up`、`degraded`、`down` が 20 以上あることも確かめるので、空のファイルや古いファイルは通りません。`spare` を無視する書き換えは、このテストで落ちることを確かめました。
- 定理の写し: `circuit.rs` のテストが、ランダムな 400 個の回路 (soft の辺、`spare` が 0 と正の `AtLeast`、`Failover`) のすべてのゲートと故障集合で、`level >= degraded` と `Mode::Core` の構造関数、`level == up` と `Mode::Full` の構造関数の同値、故障を足してもレベルが上がらないことを確かめます。
- 容量の縮退 (P4、`degradedBelow`) は実装しました。ロールの `degradedBelow: m` は、回路を作るときに `AtLeast` と `Failover` の `spare = m - needs` になります (`circuit.rs` の `Builder::up`)。項目がなければ `spare = 0` です。`m < needs` は `DegradedBelowUnderNeeds`、`m` がメンバー数を超えれば `DegradedBelowUnreachable`、`--basis sla` で `sla` が畳んだロールは `DegradedBelowUnderSla` です。スタンバイを失った `spare = 1` のフェイルオーバーロールは `degraded` で、`samples/degraded/degraded.infra` と `crates/infracle-cli/tests/degraded.rs` が確かめます。

## 影響範囲と重要度

<!-- derived-from ./metrics.md#p7-影響範囲と重要度 -->

**定義。**

- Birnbaum 重要度は `I(e) = A(S | p_e = 1) - A(S | p_e = 0)` です。hard の回路で求めます。
- 利得は `A(S | p_e = 1) - A(S)` で、`I(e) × (1 - p_e)` に等しい値です。
- `switchover share` は、`U_sw` の和のうち事象 `e` の行です。
- 影響範囲 (blast radius) は、各基本事象 `e` について、`{e}` だけを故障させたときの各サービスのレベルです。`survives` を 1 事象のシナリオで評価するのと同じです。行は、すべてのドメイン、コンポーネント、回線、数値を持つネットワークで、`--basis sla` では `sla` を持つロールも加えます。

**手順と頼る性質。** 同じ BDD で、`e` の確率だけを 1 と 0 に置き換えて 2 回計算します。`A = A(e が故障) + p_e × I(e)` は、BDD の計算の形から有理数として正確に成り立ちます。構造関数が単調なので `I(e) ≥ 0` です。

**実装。**

- 重要度: `analysis.rs:807` `importance`
- 影響範囲: `analysis.rs:931` `blast_radius`。行の範囲は `analysis.rs:905` `failure_events`

**確かめと未証明のこと。**

- `analysis.rs:1243` `importance_obeys_the_birnbaum_identity_for_every_event_of_every_sample` が、全サンプルの全事象で恒等式を確かめます。`analysis.rs:1318` `the_switchover_shares_add_up_to_the_failover_term` が、行の和が `U_sw` に一致することを確かめます。
- 重要度は `prototype/infracle_proto.py` の列挙と、影響範囲は `survives` の総当たりと照合します (`crates/infracle-cli/tests/impact.rs`)。
- 証明はありません。

## 停止の頻度

<!-- derived-from ./outage.md#計算 -->
<!-- derived-from ./metrics.md#p8-で解釈した点 -->

**定義。** この検査の確率は、基底によらず `q_e = mtbf_e / (mtbf_e + mttr_e)` です。`estimate` は使いません。`A_q` を `q` で求めた稼働率、`I_q(e)` を `q` で求めた Birnbaum 重要度とします。

| 量 | 式 |
|---|---|
| 構造による停止の頻度 (時間あたり) | `F = Σ_e I_q(e) × w_e`、`w_e = 1 / (mtbf_e + mttr_e)` |
| 切り替えによる停止の頻度 | `F_sw = Σ_r f_r(S)`、`p = q` で求める |
| 切り替えの不稼働率 | `U_sw^q = Σ_r f_r(S) × switchover_r`、`p = q` で求める |
| 年あたりの停止回数 | `(F + F_sw) × 8760` |
| 平均の停止時間 | `((1 - A_q) + U_sw^q) / (F + F_sw)` |

`f_r(S)` は[稼働率と SLO の判定](#稼働率と-slo-の判定)の切り替えの頻度です。`w_e = q_e × (1 / mtbf_e)` です。事象は稼働しているときにしか壊れないからです。2 つの項は同じ連鎖の、重ならない遷移を数えます。`F` は `S` が稼働から停止へ移る遷移、`F_sw` は `S` が稼働したままプライマリが止まる遷移です。どちらも事象 1 つの故障による遷移なので、足すと、停止と切り替えの合計の頻度です。

`U_sw^q` は、事象が `estimate` を持たなければ `avail` の `U_sw` と同じ値です。`estimate` を持てば、`A_q` が `avail` の `A` と違うのと同じく、違う値になります。`maxOutages` の判定は、年あたりの回数 `≤ maxOutages` なら met です。台に `mtbf` か `mttr` のない事象があれば `not decided` (`RateMissing`)、`--basis sla` では `not decided` (`NoRatesUnderSla`) です。

**手順と頼る性質。** 事象ごとに BDD を 2 回評価して `I_q(e)` を求め、`w_e` を掛けて足します。`F` が、全状態の上の「サービスが稼働していて、`e` が壊れると止まる遷移」の頻度に等しいのは、事象が独立で、構造関数が単調なときです。`F_sw` も同じ条件で、「サービスが稼働していて、`e` が壊れるとプライマリが止まり、サービスは止まらない遷移」の頻度に等しくなります。手順は稼働率の節に書きました。`U_sw^q` だけが、切り替えの長さについての 1 次の近似です。

**実装。** `analysis.rs:687` `outage_figures`、`analysis.rs:729` `outages`。確率は `analysis.rs:676` `p_rate`。切り替えの項は `failover_rows` を `p_rate` で呼びます。

**確かめと未証明のこと。**

- `crates/infracle-core/tests/outage.rs` の `the_outage_frequencies_are_the_transition_frequencies_on_random_models` が、300 個のランダムなモデルで、`F`、`F_sw`、`U_sw^q` が総当たりの遷移頻度に有理数として一致することを確かめます。
- 同じファイルの 2 つのテストが、[食い違い](#食い違い)の 1 番目の例 (年 21.90 回) と、2 つの故障の組でプライマリが止まる例 (年 44.54 回。FO の前は 1.00 回) を固定します。
- 平均の停止時間は「不稼働率 ÷ 頻度」として定義しているので、頻度と平均の積が不稼働率に一致するのは定義からです。独立した確かめにはなりません。

## 時相性質

<!-- derived-from ./temporal.md#遷移系 -->
<!-- derived-from ./temporal.md#探索 -->

**定義。** 性質ごとに遷移系 `M = (状態, 初期状態, 動作)` を作ります。

- 状態は、故障中の事象 `down`、使った故障の数 `used`、フェイルオーバーロールごとの現用系、`serving` か `switching`、`believes` です。事象には、フェイルオーバーロールのメンバーごとの分断事象 `Isolate:m` を加えます。
- 動作は `Fail(e)`、`Repair(e)`、`Detect(r)`、`Resume(r)`、`Promote(r, m)`、`StepDown(r, m)` です。`Fail` は `used < F` のときだけ有効で、`F` は `.faults(n)` か `--faults` (既定 1) です。`Fail` と `Repair` だけが弱公平でない動作です。
- 稼働は、`estimate` 基底の `HardOnly` の回路で評価します。`Failover` ゲートだけを状態で読みます。ロールが `serving` で、現用系のメンバーが稼働していれば真です。

判定は次のとおりです。`Reach(M)` は初期状態から到達できる状態の集合です。

| 形 | met の意味 |
|---|---|
| `singleActive(R)` | すべての `s ∈ Reach(M)` で、`believes` のうち稼働しているメンバーが 1 つ以下 |
| `always(expr)` | すべての `s ∈ Reach(M)` で `expr` が真 |
| `recovers(N)` | 弱公平なすべての振る舞いで `□(¬up(N) → ◇up(N))`。つまり `down(N) ⇝ up(N)` |

`Repair` は弱公平でないので、`recovers` は「修理を待たずに戻るか」を問います。

**手順と頼る性質。** 初期状態から幅優先で到達グラフを作ります。自分に戻る動作は足踏みとして捨てます。

- 安全性は、条件を破る状態を探します。反例は幅優先の親をたどった最短の経路です。
- 活性は、ゴールが偽の状態 `N` の部分グラフで公平な終端を探します。弱公平な動作が 1 つも有効でない状態か、強連結成分で、成分内で有効になる弱公平な動作のどれもが成分内の辺で起きるか、成分内のどこかで無効になるものです。`N` の中で公平な終端へたどれる状態があれば、反例です。
- 新しい状態が `--state-cap` (既定 1,000,000) を 1 つ超えるときに探索を打ち切ります。ちょうど上限の数で終わるグラフは完全で、met を出せます。打ち切ったグラフでは、すべての動作を記録した状態だけを終端と成分に数えます。反例があれば unmet、なければ `not decided` です。打ち切ったグラフで met は出ません。
- 反例は、出力の前に動作を再生して確かめます。確かめられなければ、判定でなくツールの不具合として出します。

この手順の正しさは、有限の遷移系での弱公平な leads-to の標準の判定に頼ります。

**実装。**

- 探索: `temporal/machine.rs:63` `explore`、足踏みの除去は `temporal/machine.rs:36` `steps`
- 判定: `temporal/mod.rs:89` `Temporal::verify`、`temporal/mod.rs:119` `safety`、`temporal/mod.rs:146` `liveness`
- 公平な終端: `temporal/live.rs:41` `find_lasso`
- 遷移系: `temporal/system.rs:365` `moves`、公平性は `temporal/system.rs:217` `is_fair`、ロールの稼働は `temporal/system.rs:295` `role_up`

**確かめと未証明のこと。**

- `crates/infracle-cli/tests/oracle.rs` が、`samples/failover/` の 6 つを故障予算 1 と 2 で、判定、状態数、最短の経路について `prototype/temporal_proto.py` と照合します。
- 400 個のランダムなモデルで、`recovers` と `tolerates` の判定の一致を確かめます ([カットセットと tolerates](#カットセットと-tolerates))。
- 実モデルの到達グラフには閉路がありません。公平な成分の手順は、合成した系のテストでだけ動いています。
- 活性の判定の正しさは、証明していません。

## RTO

<!-- derived-from ./rto.md#復旧時刻の計算 -->
<!-- derived-from ./rto.md#判定 -->

**定義。** シナリオの事象が時刻 0 に同時に壊れ、事象 `b` が時刻 `ρ(b)` に戻るとします。故障していない事象は `ρ(b) = 0` です。各ノードの戻る時刻 `T` を次の表で定めます。構造は `estimate` 基底で、soft 依存は数えません。

| ノード | `T` |
|---|---|
| ドメイン | `max(ρ(自身), T(親))` |
| コンポーネント | `max(ρ(自身), T(in のドメイン), T(hard の requires), R(データを失ったロール))`。`destroys` でデータを失った `replicas` のロールは、ここでいうデータを失ったロールに入らない (破損したものは入る) |
| ロール (k-of-n) | `max(メンバーの T の k 番目に小さい値, T(hard の requires))`。メンバーが k に足りなければ `Never`。`replicas` のロールは、メンバーの代わりに単位 (単位のメンバーの `T` の最大) を並べ、k は回路と同じ `u - (R - needs)` |
| ロール (failover) | `max(min(T(primary), min_{standby}(T(standby) + switchover)), T(hard の requires))` |
| サービス | `max(T(hard の requires))`。依存がなければ 0 |
| ネットワーク、回線 | 自身 (あれば)、`in` のドメイン、`partOf` の親の最大 |
| 接続 | 道ごとに要素の最大、道のうち最小 |

猶予のある依存 `soft(X, g)` は、`T(X) > g` なら `T(X)`、そうでなければ 0 として、hard の requires に入ります ([delayed.md](./delayed.md#検査))。この写像は `T(X)` について単調なので、`Model.time_mono` の論法は変わりません。ただし `Recovery.lean` はこの行を写していません。猶予のある依存を持つノードは、時刻 0 に動いていて猶予のあとに止まることがあるので、`T` は最初に戻る時刻ではなく、最後に止まっている時刻のあとです。

`R(r)` はロール `r` の復元の時刻です。`r` が `replication` を持ち、データを持つすべてのメンバーが失われたか、`r` が破損したときだけ数えます。

```text
R(r) = min_{B ∈ usable(r)} (T(B) + maxRestore(B))
```

使えるバックアップがなければ `Never` です。復元が自分自身を待つ (計算中に同じ `R(r)` に戻る) ときも `Never` です。

判定は、上限のない入力 (`maxRepair` のない故障事象と、`maxRestore` のない使えるバックアップ) を 2 通りに置いて挟みます。

- `T_bound`: 上限のない入力をすべて `Never` にしたサービスの `T`。
- `T_free`: 上限のない入力をすべて 0 にしたサービスの `T`。

| 条件 | 判定 |
|---|---|
| `T_bound ≤ rto` | met |
| `T_free > rto` | unmet (`RecoversLate`) |
| それ以外 | `not decided` (`RepairUnbounded`) |

上限のある事象は、どちらの評価でも `maxRepair` ちょうどで戻るとします。met は「上限のある事象がそれより早く戻っても、上限のない入力がどの値でも、目標までに戻る」ことを保証します。unmet は「上限のある事象が上限いっぱいかかると、上限のない入力がすべて 0 でも目標を超える」ことで、目標を保証できないという意味です。上限のある事象が早く戻れば間に合うこともあるので、「必ず超える」という意味ではありません。

**手順と頼る性質。** `Solver::solve` が、ノードごとにメモをとって表を再帰的に評価します。復元が自分を待つ切断に頼った結果は、メモに残しません。判定が正しいのは、`T` がすべての `ρ(b)` と `maxRestore(B)` について単調なときです。単調なら、上限のない入力のどの値でも `T_free ≤ T ≤ T_bound` です。表の各行は `max`、`min`、k 番目の値、定数の加算だけでできているので、単調です。ただし「自分を待つ復元は `Never`」という切り方が単調性を壊さないことは、自明ではありません。

`RepairUnbounded` が名前を出す事象は、上限のない入力が 12 個以下なら、ほかの入力の戻る側と戻らない側の分け方を全通り試し、その事象だけで判定が変わるものです。13 個以上なら、すべてを出します。

**実装。**

- 表: `recovery.rs:188` `Solver::solve`。フェイルオーバーは `recovery.rs:352` `failover`、復元は `recovery.rs:280` `restoration`、接続は `recovery.rs:317` `flow`
- 判定: `recovery.rs:503` `judge` (挟み込みは `recovery.rs:503` `judge` の中)。上限は `recovery.rs:450` `PIVOT_LIMIT`
- 説明の経路: `recovery.rs:378` `Solver::path`

**確かめと未証明のこと。**

- `crates/infracle-core/tests/cross_check.rs` の `recovery_times_match_a_time_stepped_simulation_on_random_models` が、300 個のランダムなモデルで、`T_bound` と `T_free` を、時刻を進めて状態を直接評価する模擬と比べます。`prototype/rto_proto.py` がサンプルで同じ照合をします (`crates/infracle-cli/tests/oracle.rs`)。
- 証明済み ([Lean の README](../proofs/lean/README.md)、`Infracle/Recovery.lean`): `solve` の表を写した時間の評価は、修理と復元のすべての入力について単調である (`Model.time_mono`)。自分を待つ復元を `Never` にする切り方を含む (`Model.solve_mono`。切るかどうかは評価中のロールの集合だけで決まり、時刻によらない)。`judge` の 3 つの判定は正しい (`Model.sandwich`、`judge_met_sound`、`judge_unmet_sound`、`judge_waiting_undecided`)。`RepairUnbounded` の事象の選び方が頼る単調性 (`Model.late_mono`)。フェイルオーバーのない部分では、`T(i) ≤ t` が「時刻 `t` に修理の済んだ事象だけで `i` が稼働する」ことと同値である (`Net.time_le_iff_up`)。
- Lean の時刻は自然数と `Never` です。1 つのモデルの入力は有限個の有理数なので、共通の分母を掛けても順序と加算は保たれ、表の各行 (`max`、`min`、k 番目、加算) と可換です。
- 証明していないこと: Rust のメモ (`memo`、`restored`) が、メモのない Lean の定義と同じ値を返すこと (文章で論じた)。`lost` と使えるバックアップの計算 (Lean では入力として与える)。k 番目を並べ替えで選ぶことと Lean の `kth` が等しいこと。`Cause` と説明の経路。フェイルオーバーを含むロールと構造関数のつながり。
- 照合: `recovery.rs` のテスト `recovery_is_monotone_and_judge_is_sound` が、手書きの 3 モデルと 150 個のランダムなモデル (ネットワーク、サブネット、回線、接続を含む) で、入力を 1 つずつ上げても `T` が下がらないこと、挟み込みと判定、`Never` にする集合についての単調性を確かめます。
- 説明の経路が止まらない不具合は FB で直しました。

## RPO

<!-- derived-from ./rpo.md#損失の計算 -->
<!-- derived-from ./rpo.md#判定 -->

**定義。** サービスの損失は、サービスが hard 依存でたどれる、`replication` を持つロールの損失の最大です。たどる範囲は、サービスの `requires`、ロールの `requires`、ロールのメンバーの `requires` です。ロール `r` の損失は、次の表の最初に当たる行で決まります。破損したロールは、この表より先に[破損と保持期間](#破損と保持期間)の規則で決まります。

| 行 | 条件 | 損失 |
|---|---|---|
| `PrimaryUp` | プライマリが時刻 0 に止まっていない | 0 |
| `Promote` | プライマリ以外に、データを失っていないデータを持つメンバーがある | `sync` なら 0、`async` なら `maxLag` |
| `WaitForPrimary` | プライマリのデータが失われていない | 0 |
| `Restore` | 失われていないバックアップがある | その `backupInterval` の最小 |
| `Lost` | それ以外 | 上限なし |

- データを持つメンバーは、`replication: "none"` ではプライマリだけ、それ以外ではすべてのメンバーです。
- 止まっているかは、`fails` の事象を `Never` にした RTO の表で、プライマリの `T` が 0 でないことです。
- 失われたデータは、`destroys` が名指ししたコンポーネントと、名指ししたドメインに `in` をたどって置かれたコンポーネントのデータです。

| 条件 | 判定 |
|---|---|
| `replication` を持つロールにたどれない | `not decided` (`NoDataRole`) |
| 損失 `≤ rpo` | met |
| それ以外 | unmet (`DataLost`) |

**手順と頼る性質。** 表を 1 回引くだけです。損失は宣言された上限だけから決まるので、`NoDataRole` のほかに `not decided` はありません。

損失は `destroys` について単調ではありません。`async` のロールで、スタンバイのデータを失うと昇格がなくなり、プライマリの修理を待つので、損失が下がります。次のモデルで確かめました (`fcfc5a3` の `infracle verify`)。

```text
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 1m, replication: "async", maxLag: 5m }
const LoseP: Scenario = { label: "a", fails: [P] }
const LosePAndS: Scenario = { label: "b", fails: [P], destroys: [S] }
```

```text
meetsRpo(Svc, LoseP): unmet  (loss 5m: Db fails over to S, replication async, maxLag 5m; objective 60s)
meetsRpo(Svc, LosePAndS): met  (loss 0s: Db waits for the repair of its only copy; objective 60s)
```

この振る舞いは [rpo.md](./rpo.md#損失の計算) の表のとおりで、不具合ではありません。サービスは長く止まる代わりに、書き込みを失いません。そのため、「`destroys` を増やしても met のまま」という読み方はできません。

**実装。**

- 表: `loss.rs:195` `role_rule`、損失は `loss.rs:243` `Rule::loss`
- サービスの損失: `loss.rs:266` `service_loss`、たどる範囲は `loss.rs:90` `reachable_roles`
- 失われたデータ: `loss.rs:74` `destroyed_components`、データを持つメンバーは `loss.rs:123` `data_members`
- 判定: `analysis.rs:958` `assertion` の中 (`Assertion::MeetsRpo` の腕)

**確かめと未証明のこと。**

- `crates/infracle-core/tests/rpo.rs` の `destroying_more_never_lowers_the_loss_unless_a_standby_is_not_promoted` が、300 個のランダムなモデルで、上の例外のほかに損失が下がらないことを確かめます。`a_sync_role_never_loses_more_than_the_same_role_with_any_lag` が、同期が非同期より多く失わないことを確かめます。
- [rpo.md](./rpo.md#例で確かめる値) の 6 行を、`samples/rpo/` と `crates/infracle-cli/tests/rpo.rs` が再現します。
- 証明はありません。単調性の証明は、成り立たないので計画にありません。

## 破損と保持期間

<!-- derived-from ./corruption.md#使えるバックアップ -->
<!-- derived-from ./corruption.md#損失の計算 -->

**定義。** 時刻 0 は破損に気づいた時刻です。ロール `r` を破損させるシナリオの `maxDetection` を `d` とします。`r` のバックアップ `B` が使えるのは、次の両方が成り立つときです。

1. `B` のデータが、同じシナリオの `destroys` で失われていない。
2. `retention(B) ≥ backupInterval(B) + d`。

破損したロールの損失は、使えるバックアップの `backupInterval(B) + d` の最小です。使えるものがなければ上限なしです。スタンバイと複製の方式は数えません。RTO では、破損したロールのすべてのメンバーが `R(r)` を待ちます。`survives` では、破損したロールのすべてのメンバーが時刻 0 に止まります。

**手順と頼る性質。** 条件 2 は次の論法に頼ります。破損が時刻 `c` に起きると、`c` より前の最新のバックアップの年齢は、時刻 `c + d` に `backupInterval + d` 以下です。保持期間がそれ以上なら、そのバックアップは残っています。損失と RTO は、同じ関数で使えるバックアップを決めます。

**実装。**

- 使えるバックアップ: `loss.rs:150` `usable_backups`、損失の選び方は `loss.rs:175` `newest_backup`
- 損失: `loss.rs:195` `role_rule` の中 (`role_rule` の先頭)
- RTO: `recovery.rs:160` `new` の中 (`Solver::new` の `lost`) と `recovery.rs:280` `restoration`

**確かめと未証明のこと。**

- `crates/infracle-core/tests/corruption.rs` が、ランダムなモデルで、保持期間を延ばしても損失が増えず復旧が遅れないこと、`maxDetection` を延ばしても損失が減らないこと、破損したロールの損失と復旧が `replication` によらないことを確かめます。
- `prototype/rto_proto.py` が、使えるバックアップを破損の時刻と取った時刻の列挙で求め、Rust の値と照合します。
- 証明はありません。

## ネットワークの経路と到達

<!-- derived-from ./network.md#経路の選び方 -->
<!-- derived-from ./network.md#経路が稼働する条件 -->

**定義。** ネットワーク `at` から宛先 `dest` への経路の選び方 `choose(at, dest)` は、最長一致です。

- `at = dest` なら届いています (`Deliver`)。
- 候補は、`at` と `dest` が共有する最も深い祖先 `P` のローカル経路と、`at` の `routes` のうちキーが `dest` か `dest` の祖先であるものです。`default` の深さは 0 です。
- 候補のうち、キーが `partOf` の木で最も深いものを選びます。候補がなければ届きません。

接続 `from → to` の道は、始点のネットワークから `choose` をたどり、同じネットワークを 2 度通らない道 (単純道) のすべてです。コンポーネントのホップは、来たネットワーク以外のすべての `attaches` へ進みます。回線のホップは、反対の端へ進みます。

接続のゲートは次の形です。

```text
up(flow, F) = ∨_{道 π} ∧_{x ∈ elements(π)} up(x, F)
```

`elements(π)` は、道が通るネットワーク、ローカル経路の祖先 `P`、ホップのコンポーネントと回線です。端点のコンポーネント自身は含めません。ネットワークのゲートは、自身の事象 (あれば)、`in` のドメイン、`partOf` の親の `And` です。回線のゲートは、自身の事象と `in` のドメインの `And` です。

**手順と頼る性質。** 道の探索は、名前解決の最後に 1 回だけ行い、モデルに保存します。回路、RTO、`paths` はその道だけを読みます。

- 探索の前に、各ネットワークから宛先へ `choose` のグラフで届くかを逆向きに求め、届かないネットワークには入りません (`aim`)。
- 道が 1024 本を超えるか、探索が `2^20` 手を超えると `PathLimit` エラーです。道がなければ `Unreachable` エラーです。
- 道を OR で束ねるので、道が共有するゾーンや回線は 1 つの事象として 1 回だけ数えます。接続の稼働率は BDD で正確に求めます。

**実装。**

- 経路の選び方: `network.rs:55` `choose`、ホップの先は `network.rs:86` `next_networks`
- 道の探索: `network.rs:128` `find_paths`、`network.rs:185` `Walker::aim`、`network.rs:257` `Walker::walk`
- 上限と診断: `network.rs:316` `finish`。上限は `network.rs:13` `PATH_LIMIT` と `network.rs:18` `WALK_LIMIT`
- ゲート: `circuit.rs:493` `at` の中 (ネットワーク)、`circuit.rs:493` `at` の中 (回線)、`circuit.rs:493` `at` の中 (接続)
- 到達だけを求める関数: `network.rs:155` `reaching` (侵害耐性が使う)

**確かめと未証明のこと。**

- `crates/infracle-cli/tests/network.rs` が、[network.md](./network.md#例で確かめる値) の表の値と、試作との一致を確かめます (`the_one_location_model_matches_the_prototype`、`the_two_location_model_matches_the_prototype`)。
- 探索がすべての単純道を返すことは、証明していません。ランダムなモデルとの照合もありません。

## 侵害耐性の最小集合

<!-- derived-from ./compromise.md#接続できる条件 -->
<!-- derived-from ./compromise.md#計算 -->
<!-- derived-from ./compromise.md#s2a-で解釈した点 -->

**定義。** 故障は考えません。すべての要素が稼働しています。攻撃者の足場 (position) は 3 種類です。

| 足場 | 発信者 | 接続を試せる部品 |
|---|---|---|
| `Origin(n)` | 起点のネットワーク `n` | すべての部品 |
| `Owned(c)` | 乗っ取った部品 `c` | すべての部品 |
| `Relay(c, K)` | 中継 `c`。`K` は持ってきた発信元の集合 | `c` の `forwardsTo` のロールのメンバー |
| `Channel(c)` | (S3) チャネル `c` にメッセージを入れられる | 接続はしない。`c` の `deliversTo` のメンバーに配る |

足場 `p` から部品 `x` に接続できるのは、次の両方が成り立つときです。

- 経路: 発信者のネットワークのどれかから、`x` の `attaches` のどれかへ、経路の規則で届く。
- ファイアウォール: `x` に `guardedBy` がないか、そのどれかが発信者を許す。中継が `passthrough` なら、中継自身は発信元として見えません。どの足場でも、`K` のどれかを許せば通します。

接続できた部品 `x` について、次の足場に進めます。

- `x` が中継なら `Relay(x, K')` へ進みます。`x` が `keepsSource` か `passthrough` なら `K' = K ∪ {発信者}`、そうでなければ `K' = ∅` です。
- `x` が乗っ取れるなら `Owned(x)` へ進みます。

チャネル (S3、`deliversTo` を持つ部品) には、接続ではなく権限で入ります。経路とファイアウォールは読みません。

- 送れる足場: `sendersAll: true` か、`senders` も `sendersAll` も書いていない (`UnrestrictedChannel`) なら、`Origin(n)` と `Owned(x)` のすべて。`senders` を書けば、`Owned(x)` のうち `x` が `senders` に名指しされているか、`senders` のロールのメンバーであるもの。`Relay` と `Channel` は送りません。実装は `compromise.rs:253` `may_send`。
- `Channel(c)` からは、`c` の `deliversTo` のロールのメンバー `m` ごとに、`m` がチャネルなら `Channel(m)` へ、乗っ取れるなら `Owned(m)` へ進みます。それ以外の `m` には届くだけです。
- 標的に届くのは、どれかの足場から標的 (ロールならメンバーのどれか) に接続できるか、`Channel(c)` があって標的が `c` 自身か `c` の配る先のときです。

乗っ取ってよい部品の集合を `A` とします。`closure(A)` は、`Origin(起点)` から、`Owned(c)` には `c ∈ A` のときだけ進んでたどれる足場の全体です。`hit(A)` は、`closure(A)` のどれかの足場から標的 (ロールならメンバーのどれか) に接続できることです。最小侵害集合は、`hit(A)` を満たし、どの真部分集合も満たさない `A` です。

`resistsCompromise(T, n)` の判定は次のとおりです。

| 条件 | 判定 |
|---|---|
| 標的 (ロールならすべてのメンバー) が `attaches` を持たず、どれもチャネルでない | `not decided` (`the target attaches to no network`) |
| 起点から経路でどの部品にも届かず (ファイアウォールは見ない)、起点が送れるチャネルもない | `not decided` (`the origin reaches no component`) |
| 大きさ `n` 以下の最小侵害集合がない | met |
| それ以外 | unmet |

調べる大きさの上限は `max(--max-set, n)` です。`--max-set` の既定は 3 です。上限が `n` 以上なので、met は「どの `n` 個以下の部品を乗っ取っても、標的に接続できない」と同じです。

**手順と頼る性質。**

1. 候補を、`closure(乗っ取れるすべて)` に現れる `Owned(c)` の `c` に絞り、名前の順に並べます。
2. 大きさ 0 から上限まで、候補の組み合わせを順に試します。見つけた集合を含む組は飛ばします。組ごとに `closure` を作り、`hit` を調べます。

この手順は 2 つの性質に頼ります。

- 閉包の単調性: `A ⊆ B` なら `closure(A) ⊆ closure(B)`。次の足場の計算は `A` を読まず、`A` は `Owned` に進むかだけを決めるので、コードの形から成り立ちます。`hit` も単調になります。
- 絞り込みで集合を失わないこと: 最小侵害集合 `A` が、`closure(乗っ取れるすべて)` に現れない `c` を含むとします。単調性から `closure(A) ⊆ closure(すべて)` なので、`Owned(c)` は `closure(A)` に現れません。`c` を除いても閉包は変わらず、`A` は最小ではありません。

列挙が最小の集合をちょうど返すことは、[カットセットと tolerates](#カットセットと-tolerates) と同じ論法です。

**実装。**

- 判定: `compromise.rs:116` `Attack::report`。上限は `compromise.rs:116` `report` の中、met の条件は `compromise.rs:116` `report` の中
- 列挙: `compromise.rs:295` `minimal_sets` (候補の絞り込み) が、`minimal.rs:10` `minimal_sets` を呼ぶ
- 閉包: `compromise.rs:336` `closure`、`compromise.rs:387` `moves`、`compromise.rs:435` `hits`
- 接続: `compromise.rs:472` `can_connect`、`compromise.rs:462` `own` (`passthrough`)、`compromise.rs:508` `admits`

**確かめと未証明のこと。**

- `crates/infracle-cli/tests/compromise.rs` が、サンプルと変種の判定と集合を、`prototype/compromise_proto.py` の 2 つの方法 (集合の数え上げと、足場のグラフの単純道) の答えと照合します。
- 証明済み ([Lean の README](../proofs/lean/README.md#侵害の閉包)): 足場の閉包は乗っ取ってよい部品について単調である (`Game.reach_mono`、`Game.breaks_mono`)。最小侵害集合の部品は、すべてを許したときの閉包に現れる (`Game.minimal_owned_in_closure_all`)。絞り込んだ候補でも、届く集合はすべて候補の中の届く集合を含む (`Game.breaks_restrict`)。`minimal_sets` に渡す述語は上に閉じている (`Game.breaksIdx_upClosed`)。列挙は[カットセットと tolerates](#カットセットと-tolerates) と同じ定理で正しい。
- Lean の `Game` は、次の足場の計算を引数として抽象化し、`allowed` を読むのは `Owned` に入るときだけとしている。Rust の `compromise.rs:336` `closure` がその形であることは、コードを読んで確かめた (証明ではない)。経路、ファイアウォール、中継、チャネル (S3) の中身は、この抽象の中にある。
- 照合: `compromise.rs` のテストが、チャネルを含むモデルで、許す部品の集合のすべての組について閉包の単調性を確かめる。計画の前の 1 回限りの確かめでは、ランダムな 1,200 モデルで反例がなかった。

## 食い違いの検査 (drift)

<!-- derived-from ./cli-reference.md#drift -->

`infracle drift` は判定を出しません。`terraform` の項目を持つ宣言を state のリソースと照らし、項目ごとに `DriftMissing`、`DriftMismatch`、`DriftKind`、`DriftUnmodeled` を出します。数値は読みません。意味は「宣言が書いた関係 (`in`、`partOf`、`attaches`、`between`、state が示す経路、`resistsCompromise` があればファイアウォールと転送先) が、state から作った宣言と一致する」ことです。実装は `terraform/drift.rs:923` `drift` で、確かめは CLI のテスト (`crates/infracle-cli/tests/terraform.rs` など、`terraform` で始まる 4 つ) です。証明はありません。

## 食い違い

<!-- derived-from #停止の頻度 -->
<!-- derived-from #rto -->

この文書を書くときに、実装と設計の文書を照らして見つけた食い違いです。文書は実装に合わせていません。

1. **停止の頻度の 2 つの項が、違う頻度の定義を使っていた (FO で直しました)。** FO で、切り替えを連鎖の遷移の頻度として定め直しました ([稼働率と SLO の判定](#稼働率と-slo-の判定))。下の例のモデルは、年 21.90 回になります。以下は直す前の記録です。[outage.md](./outage.md#構造による停止) は「事象は稼働しているときにしか壊れないので、`1 / mtbf` ではない」として、構造の項に `w_e = 1 / (mtbf + mttr)` を使います。切り替えの項 `F_sw` は `1 / mtbf` を使っていました (`fcfc5a3` の analysis.rs 446 行の `rate` と 632 行)。これは当時の [metrics.md](./metrics.md#p8-で解釈した点) の書くとおりなので、実装と文書の食い違いではなく、定義の中の食い違いです。次のモデルで確かめました (`fcfc5a3` の `infracle avail`)。プライマリ `P` とスタンバイ `S` は、どちらも `mtbf: 100h, mttr: 100h` です。
   - 出力は `switchover 87.60/y` です。`P` は 200 時間に 1 回しか壊れられないので、年に 43.8 回が上限です。
   - 「`S` が稼働していて `P` が壊れる」遷移の頻度は `q_P × q_S / mtbf_P = 0.25 / 100` で、年 21.9 回です。
   - `P` が `S` の故障中に壊れる遷移は、構造の項にも数えられるので、二重に数えています。
   - この例では回数を多く出すので `maxOutages` の判定は厳しい側にずれます。ただし `F_sw` は単独の事象でプライマリを止めるものだけを数えます。事象の組でプライマリが止まる切り替えは数えません。そのため、上限とも下限とも言えません。同じ `1 / mtbf` を使う `U_sw` (SLO の判定) にも同じことが言えます。
   - FO の試作 (`prototype/outage_proto.py`) で、少なく出るモデルを作りました。プライマリが 1-of-2 のロールに依存するモデルで、FO の前は年 1.00 回、遷移の頻度は年 44.54 回、シミュレーションは年 44.70 回です。
2. **`meetsRto` が答えを返さないモデルがあった (FB で直しました)。** 経路の説明を、`solve` と同じ文脈でたどるようにしました。以下は直す前の記録です。 [roadmap](./roadmap.md#前提の確かめ) のモデルで、`fcfc5a3` の debug ビルドの `infracle verify` は 5 秒で終わりませんでした。`T` の値でなく、`Solver::path` の説明の経路が止まりませんでした。
3. **`survives` と `meetsRto` が、`replication: "none"` のプライマリを `destroys` したときに食い違う (既知)。** `survives` はスタンバイを止めませんが、`meetsRto` はスタンバイにも復元を待たせます。[metrics.md](./metrics.md#p11-で解釈した点) に書いてあります。
4. **`meetsRpo` と `meetsRto` が違うバックアップを選ぶことがある (既知)。** 損失は `backupInterval` が最小のものを、復旧は戻すのが最も早いものを選びます。両方を同時に達成できるとは限りません。[corruption.md](./corruption.md#復旧時刻の計算) に書いてあります。
5. **(F2 で解決) 最小カットセットの列挙が上方閉包に頼る、という書き方は強すぎる。** F2 で、列挙が単調性なしに最小の集合を返すことを証明し、README を直した。元の指摘: [Lean の README](../proofs/lean/README.md#最小カットセット列挙への使い方) は、列挙が `stops_upward_closed` に頼ると書きます。大きさの順の列挙で、見つけた集合を含む組を飛ばしても、最小の集合をちょうど返すことは単調性なしに成り立ちます。単調性が要るのは、最小カットセットの一覧が止める集合の全体を表す、という読み方のほうです ([カットセットと tolerates](#カットセットと-tolerates))。
