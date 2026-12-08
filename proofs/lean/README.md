# infracle の構造関数と縮退の Lean 4 証明

<!-- derived-from ../../docs/design.md#意味論の核-基本事象と構造関数 -->
<!-- derived-from ../../docs/roadmap.md#p2-lean-4-による証明 -->

このディレクトリは Lean 4 のプロジェクトです。[設計](../../docs/design.md#意味論の核-基本事象と構造関数)の構造関数と、3 値の縮退レベル (`down < degraded < up`) を定義し、[ロードマップ P2](../../docs/roadmap.md#p2-lean-4-による証明) の 5 つの性質を証明します。縮退を Rust に実装する P4 の前に、その意味論が安全であることを示すためです。

証明したことは次の 5 点です。

1. 構造関数は故障集合について単調です。
2. 3 値レベルは故障集合について単調です。
3. レベルが `degraded` 以上であることは、hard 依存だけの構造関数が真であることと同値です。
4. レベルが `up` であることは、soft 依存も hard とみなし、各ロールに容量の余裕まで求める構造関数が真であることと同値です。
5. 容量の縮退 (`needs k`、`degraded_below m`) を加えても 2 から 4 が成り立ちます。

加えて、最小カットセットを大きさの昇順に列挙する手順が頼る補題も証明しました。サービスを止める故障集合の全体は、上に閉じています。

[ロードマップ F2](../../docs/roadmap.md#f2-最小集合の列挙と閉包の単調性の証明) で、次の 3 点を加えました。

6. 最小集合を列挙する手順 (`minimal_sets`) は、大きさ k 以下の極小の集合をちょうど返します。`resistsCompromise` の `met` は、この結果から正しく決まります。カットセットと `tolerates` は P13 から BDD の取り出しを使い、その正しさは性質 9 です。
7. 侵害の閉包は、乗っ取ってよい部品の集合について単調です。
8. 候補を「すべてを乗っ取ってよいときの閉包に現れる部品」に絞っても、極小の集合を失わず、判定も変わりません。

[ロードマップ P13](../../docs/roadmap.md#p13-最小カットセットを-bdd-から取り出す) の段 L2 で、次の 1 点を加えました。

9. 決定木 (共有のない BDD) から最小集合を取り出す再帰 (`minsol`) は、大きさ k 以下の極小の集合をちょうど返します。6 の手順と同じ集合です。止める関数が単調であることは要りません。

Mathlib は使いません。Lean 4 の標準ライブラリだけで書いています。

## ビルドと検査

Lean のツールチェーンは [`lean-toolchain`](./lean-toolchain) が固定します (`leanprover/lean4:v4.36.0`)。

```text
cd proofs/lean
lake build                          # 定理、例、公理の検査をまとめてビルドする
lake env lean CheckAxioms.lean      # 主定理ごとに #print axioms を出す
lake exe level-oracle < cases.json  # 回路のレベルを Lean の定義で評価する (下の「Rust との照合」)
```

`lake build` は `Infracle` (定義、定理、例)、`CheckAxioms`、`level-oracle` をビルドします。どちらかが失敗すると終了コードは 0 になりません。

[`CheckAxioms.lean`](./CheckAxioms.lean) は主定理ごとに `#check_axioms` を呼びます。このコマンドは、定理が Lean の標準の 3 公理 (`propext`、`Classical.choice`、`Quot.sound`) の外に依存すると、ビルドを失敗させます。そのうえで `#print axioms` を実行します。出力は [`axioms.txt`](./axioms.txt) に記録してあります。主定理が使う公理は `propext` と `Quot.sound` だけで、`Classical.choice` は使いません。

`proofs/lean` の中に、証明を省く記述も、`axiom` の宣言もありません。

## 構成

| ファイル | 内容 |
|---|---|
| [`Infracle/Level.lean`](./Infracle/Level.lean) | 3 値のレベルと、その順序、meet、soft による引き下げ |
| [`Infracle/Circuit.lean`](./Infracle/Circuit.lean) | ゲートと回路、回路の評価、評価の関係を保つ帰納法 |
| [`Infracle/Structure.lean`](./Infracle/Structure.lean) | 2 値の構造関数、性質 1、上方閉包の補題 |
| [`Infracle/Degraded.lean`](./Infracle/Degraded.lean) | レベルの評価、性質 2 から 5 |
| [`Infracle/Examples.lean`](./Infracle/Examples.lean) | 小さな回路の判定を `decide` で確かめる例 |
| [`Infracle/Minimal.lean`](./Infracle/Minimal.lean) | 最小集合の列挙の手順と、性質 6 |
| [`Infracle/CutTree.lean`](./Infracle/CutTree.lean) | 決定木から最小集合を取り出す再帰と、性質 9 |
| [`Infracle/Reach.lean`](./Infracle/Reach.lean) | 頂点を絞った到達、侵害の閉包、性質 7 と 8 |
| [`CheckAxioms.lean`](./CheckAxioms.lean) | 主定理の公理の検査 |
| [`LevelOracle.lean`](./LevelOracle.lean) | 実行ファイル `level-oracle`。JSON の回路に `Circuit.level` と `Circuit.sf` を適用する |
| [`scripts/gen-level-oracle`](./scripts/gen-level-oracle) | 乱数の回路を作り、`level-oracle` の答えと合わせて `oracle/level.json` に書く |
| [`oracle/level.json`](./oracle/level.json) | Rust のテストが読む、回路と Lean の答え |

## Rust との照合

<!-- constrained-by ../../docs/degraded.md#一致の確かめ方 -->

`level-oracle` は、Lean の定義そのものを実行します。`Circuit.level` と `Circuit.sf` を呼び、定義の写しは持ちません。標準入力から JSON の配列を読みます。要素は 1 つの事例で、`gates` (回路、手前から順) と `failed` (故障した基本事象の名前の配列) を持ちます。ほかの項目は無視します。

```text
{"gates": [{"kind": "event", "event": "a"},
           {"kind": "and", "deps": [{"target": 0, "soft": false}]},
           {"kind": "atLeast", "k": 1, "spare": 0, "members": [0]},
           {"kind": "failover", "k": 1, "spare": 1, "members": [0, 1], "primary": 0}],
 "failed": ["a"]}
```

出力は、入力と同じ順の配列です。要素は `{"levels": ["down" | "degraded" | "up", ...], "sf_core": [bool, ...], "sf_full": [bool, ...]}` で、ゲート 1 つにつき 1 つの値を持ちます。`sf_core` と `sf_full` は `Circuit.sf Mode.core` と `Mode.full` です。

ゲート `j` は、`j` より前のゲートだけを参照できます。後ろのゲート、自分自身、負の数や整数でない値を参照すると、黙って直さずに標準エラー出力へ理由を書き、終了コード 1 で終わります。

`scripts/gen-level-oracle` は、シード固定の乱数で事例を 300 個作ります (ゲートは 5 から 20 個)。`level-oracle` に通して、入力と答えを [`oracle/level.json`](./oracle/level.json) に書きます。`atLeast` と `failover` の `spare > 0`、soft の辺、根のレベルの `up`、`degraded`、`down` が、それぞれ 20 事例以上に現れなければ、スクリプトは失敗します。`--check` は、コミット済みのファイルが最新かを確かめます。

```text
LAKE=/path/to/lake python3 -I proofs/lean/scripts/gen-level-oracle
```

`oracle/level.json` の形は、`{"schema": "infracle-level-oracle/1", "seed": 整数, "cases": [事例...]}` です。事例は上の入力の項目に、出力の 3 つの配列を足したものです。根は最後のゲートです。

## 定義

### 基本事象と故障集合

基本事象の型 `E` は任意です。故障集合は述語 `F : E → Bool` で、`F e = true` は事象 `e` が故障したことを表します。有限性は仮定しません。

`FailSubset F G` は `F ⊆ G` です。`F` で故障した事象がすべて `G` でも故障していることを、点ごとの含意 (`∀ e, F e = true → G e = true`) で表します。

### ゲートと回路

回路は、設計の `Circuit` と同じ形の有向非巡回グラフです。

- `Dep n` は `and` ゲートの辺です。参照先 `target : Fin n` と、soft かどうかの印 `soft : Bool` を持ちます。`soft = true` は `requires <Role> soft` に当たります。
- `Gate E n` は、`n` 個のゲートの後ろに置かれる 1 つのゲートです。
  - `event e` は、基本事象 `e` が故障していないことを表します。
  - `and deps` は、`deps` の依存がすべて稼働していることを表します。soft の辺は縮退だけを起こします。
  - `atLeast k spare members` は、`needs k` と `degraded_below m` を持つロールです。`m = k + spare` です。`members` のうち `k` 個以上が稼働していれば役割を果たし、`m` 個以上が稼働していれば縮退しません。
  - `failover k spare members primary` は、Rust の `Gate::Failover` に当たります。`atLeast` と同じく `needs k` と `degraded_below m` (`m = k + spare`) を持ちます。静的な読み (構造関数とレベル) は `atLeast k spare members` と同じです (`Gate.failover_static`)。`primary` は静的な読みに効きません。スタンバイを失った `spare = 1` のロールは `degraded` です (`Examples.lean`)。
- `Circuit E n` は、`empty` から `push` でゲートを 1 つずつ足して作る、`n` 個のゲートの回路です。

`n` 番目に足すゲートが参照できるのは、手前の `n` 個だけです (`Fin n`)。したがって閉路は書けません。1 つのゲートを複数の親が参照できるので、共有された依存を 2 回数える誤りは起きません。

`Circuit.eval` は、ゲートを手前から順に評価します。ゲートの読み方 `step` を引数に取ります。構造関数とレベルは、同じ `eval` に別の `step` を渡した結果です。

`Circuit.All P c` は、回路 `c` のすべてのゲートが性質 `P` を満たすことです。`Gate.NoSpare` は、ゲートが容量の余裕を持たないこと (`atLeast` と `failover` なら `spare = 0`) です。`Circuit.NoSpare c` は、`c` のすべてのゲートが `Gate.NoSpare` であること、つまり `degraded_below` を使わない回路です。

`atLeast` の `spare` を `k` との差で持つのは、`k ≤ m` を型で保証するためです。`m < k` の回路は書けません。DSL の `degraded_below m` は `spare = m - k` に当たります。

### 設計のノードとゲートの対応

設計の[ノードごとの稼働条件](../../docs/design.md#意味論の核-基本事象と構造関数)は、次のゲートで表せます。この対応は文章で、Lean の定理ではありません。

| ノード | ゲート |
|---|---|
| `domain` | 自身の `event` ゲートと親ドメインのゲートを hard で束ねる `and` |
| `component` | 自身の `event`、`in` で置かれたドメイン、hard の `requires` の先を束ねる `and`。`requires <Role> soft` は `soft = true` の辺にする |
| `role` | `fulfils` 節で名前を挙げるコンポーネントを `members` にした `atLeast needs spare` と、`requires` の先を束ねる `and`。`replicas: R` のロール ([replicas.md](../../docs/replicas.md)) は、単位 (`spreadOver` の階層のドメインごとのメンバーの `and`、またはメンバー) を並べた `atLeast (u - (R - needs)) spare` で、新しいゲートは使わない |
| `service` | `requires` の先を束ねる `and` |

`fulfils` の項目に付けられる語は `primary` だけで、soft はありません。したがって `soft` の印は `and` の辺にだけ付けます。

### 構造関数

`Mode` は、構造関数が 2 つの任意部分をどう読むかを決めます。

| `Mode` | soft の辺 | `atLeast k spare` の必要数 | 意味 |
|---|---|---|---|
| `Mode.core` | 無視する | `k` | サービスが核となる機能を果たす |
| `Mode.softHard` | hard とみなす | `k` | 容量の余裕を使わない回路での「何も欠けていない」 |
| `Mode.full` | hard とみなす | `k + spare` | 何も欠けていない |

`Circuit.sf md F c i` は、故障集合 `F` の下でゲート `i` が稼働するかを返します。`event` は `F e = false` のとき、`and` は読む辺がすべて稼働しているとき、`atLeast` は必要数以上のメンバーが稼働しているときに真です。`Mode.core` と `Mode.softHard` は、プロトタイプの `up(n, failed, with_soft=False)` と `with_soft=True` に当たります。

`Circuit.Stops md c i F` は、故障集合 `F` がゲート `i` を止めること、つまり `Circuit.sf md F c i = false` です。止める故障集合の全体が、最小カットセットの探索の対象です。

### レベル

`Level` は `down < degraded < up` の 3 値です。`Level.min` は低いほうを返し、`Level.inf` はリストの meet です (空なら `up`)。`Level.softened` は soft の辺が通すレベルで、`down` を `degraded` に、`degraded` と `up` はそのままにします。

`Circuit.level F c i` は、ゲートを次のように評価します。

- `event e` は、`e` が故障していれば `down`、していなければ `up` です。
- `and deps` は、辺のレベルの meet です。hard の辺は先のレベルをそのまま通します。soft の辺は `softened` したレベルを通します。
- `atLeast k spare members` は、`up` のメンバーが `k + spare` 個以上なら `up` です。そうでなく、`degraded` 以上のメンバーが `k` 個以上なら `degraded` です。どちらでもなければ `down` です。

**`degraded` の意味。** サービスの核となる機能は果たしていますが、何かが欠けている状態です。形式的には、`Mode.core` の構造関数が真で、`Mode.full` の構造関数が偽であることです (`level_eq_ite`)。欠けているものは次のどちらかです。

- soft 依存が稼働していません。soft の先が `degraded` のときも、依存元は `degraded` です。先が全部は稼働していないからです。
- あるロールで、稼働しているメンバーが `needs` を満たしますが `degraded_below m` の `m` に届きません。メンバーが soft 依存を失って `degraded` になった場合も、`up` のメンバーとして数えないので、`m` に届きません。

hard 依存か `needs` が満たされなければ `down` です。soft の欠けは、それを `down` にはしません。

`spare = 0` の `atLeast k` は、メンバーのうち `k` 番目に良いレベルです (`atLeast_level_ge_iff`)。

## 定理

名前は `Infracle.` を省いて書きます。

| 性質 | Lean の名前 | 主張 |
|---|---|---|
| 1 | `Circuit.sf_mono` | `F ⊆ G` で、ゲートが `G` の下で稼働しているなら、`F` の下でも稼働している。どの `Mode` でも成り立つ |
| 1 の系 | `Circuit.stops_upward_closed` | ゲートを止める故障集合の全体は上に閉じている。止める集合の上位集合は、やはり止める |
| 2 | `Circuit.level_mono` | `F ⊆ G` なら、`G` の下のレベルは `F` の下のレベル以下である |
| 3 | `Circuit.degraded_le_level_iff` | レベルが `degraded` 以上であることは、`Mode.core` の構造関数が真であることと同値である |
| 4 (修正後) | `Circuit.level_eq_up_iff` | レベルが `up` であることは、`Mode.full` の構造関数が真であることと同値である |
| 4 (元の形) | `Circuit.level_eq_up_iff_softHard` | 容量の余裕がない回路 (`NoSpare`) では、レベルが `up` であることは、`Mode.softHard` の構造関数が真であることと同値である |
| 5 | 上の 2 から 4 | `atLeast` に `spare` を持たせた回路で、そのまま成り立つ。`spare = 0` の回路は `sf_full_eq_sf_softHard` で元の形に戻る |

性質 4 は、容量の縮退を加えると次のように直ります。

- 元の主張は、「レベルが `up` であることは、soft も hard とみなした構造関数が真であることと同値」です。容量の余裕を持つゲートは、`up` に `k` 個ではなく `k + spare` 個のメンバーを要するので、この形は成り立ちません。
- 修正後の主張は、「レベルが `up` であることは、soft も hard とみなし、すべての `atLeast k spare` ゲートの必要数を `k` から `k + spare` に上げた構造関数が真であることと同値」です。これが `level_eq_up_iff` で、`Mode.full` の構造関数です。
- 余裕がない回路 (`spare = 0`) では必要数が変わらず、元の主張に戻ります。これが `level_eq_up_iff_softHard` です。

主張を弱めた箇所はありません。

性質 5 を独立した定理にしなかったのは、容量の縮退を最初からゲートに入れて 1 つのモデルにしたからです。性質 2 から 4 の定理が、そのまま容量の縮退を含みます。

補助の定理もあります。

| Lean の名前 | 主張 |
|---|---|
| `Circuit.level_eq_ite` | レベルは、`Mode.full` が真なら `up`、そうでなく `Mode.core` が真なら `degraded`、どちらでもなければ `down`。プロトタイプの `survives` の判定と同じである |
| `Circuit.sf_full_le_sf_core` | `Mode.full` が真なら `Mode.core` も真である |
| `Circuit.sf_full_eq_sf_softHard` | 容量の余裕がない回路では、`Mode.full` と `Mode.softHard` の構造関数は等しい |
| `Gate.atLeast_level_ge_iff` | `spare = 0` の `atLeast k` のレベルは、`ℓ` 以上であることと、`ℓ` 以上のメンバーが `k` 個以上あることが同値である (`ℓ` が `down` でないとき) |
| `Gate.failover_static` | `failover k spare members primary` の構造関数 (どの `Mode` でも) とレベルは、`atLeast k spare members` のものと等しい。性質 1 から 4 は、`failover` を含む回路にそのまま成り立つ |
| `Circuit.eval_rel` | 2 つの評価が、ゲートごとに関係を保つなら、回路全体でも関係を保つ。性質 1、3、4 は、この帰納法を 1 回使い、ゲートごとの補題を示すだけで済む |

性質 2 は、性質 1、3、4 から導きます。レベルは「`degraded` 以上か」と「`up` か」の 2 つの事実で決まり、どちらも故障集合について単調だからです。

### 最小カットセット列挙への使い方

P13 より前は、最小カットセットを大きさの昇順の総当たり (`minimal_sets`) で求めていました。今は BDD から取り出します ([決定木からの取り出し](#決定木からの取り出し))。取り出しの正しさは単調性に頼りません。`stops_upward_closed` に頼るのは、取り出した族が止める集合の全体を表すこと (`CutTree.pred_iff_covered`) です。ゲートを止める集合を、大きさ `n` から `n + 1` に広げても、止まったままです。

この補題が言うのは上方閉包だけです。総当たりが極小の集合をちょうど返すことは[最小集合の列挙](#最小集合の列挙)で、取り出しが同じ集合を返すことは[決定木からの取り出し](#決定木からの取り出し)で証明しました。

## 最小集合の列挙

<!-- constrained-by ../../docs/roadmap.md#f2-最小集合の列挙と閉包の単調性の証明 -->

[`Infracle/Minimal.lean`](./Infracle/Minimal.lean) は、Rust の `minimal_sets(n, k, pred)` ([`minimal.rs`](../../crates/infracle-core/src/minimal.rs)) と同じ形の手順 `Minimal.minimalSets n k pred` を定義し、その正しさを証明します。

### 表し方

- **添字の集合**は、`n` 未満の自然数の増加列です。Rust が `pred` に渡す `&[usize]` と同じ形です。証明では、これを `List.range n` の部分列 (`S <+ List.range n`) として扱います。部分集合も部分列 (`T <+ S`) です。2 つの読み方が同じであることは `sublist_range_iff` が示します。
- **`combos n size`** は、大きさ `size` の組み合わせを辞書順に並べます。先頭を取るものを先に、取らないものを後に並べる再帰です。`mem_combos` が、これが大きさ `size` の添字の集合をちょうど並べることを示します。順序は `decide` の例 (`combos 4 2`) で固定しました。
- **手順** `minimalSets` は、大きさ `0` から `min k n` までの各大きさについて組み合わせを順にたどり、見つけた集合を含む組み合わせを飛ばし、`pred` を満たすものを足します。含むかどうかの判定 `covered` は Rust と同じく、見つけた集合の各要素が組み合わせに `contains` されるかを見ます。
- **極小** (`IsMinimal n pred S`) は、`S` が添字の集合で、`pred S` が真で、`pred` を満たす `S` の部分列が `S` 自身だけであることです。

### 定理

| Lean の名前 | 主張 |
|---|---|
| `Minimal.mem_minimalSets` | `S ∈ minimalSets n k pred ↔ IsMinimal n pred S ∧ S.length ≤ k`。`pred` に仮定を置かない |
| `Minimal.covered_minimalSets` | `pred` を満たす大きさ k 以下の添字の集合は、結果のどれかを部分列として含む |
| `Minimal.exists_small_iff` | `m ≤ k` のとき、結果に大きさ `m` 以下の集合があることと、`pred` を満たす大きさ `m` 以下の添字の集合があることは同値である。`tolerates` と `resistsCompromise` の判定の根拠 |
| `Minimal.pred_iff_covered` | `pred` が上に閉じていれば (`UpClosed`)、大きさ k 以下の添字の集合で `pred` が真であることと、結果のどれかを含むことは同値である |
| `Minimal.minimalSets_eq_nil_iff` | 結果が `[[]]` であることと、`pred []` が真であることは同値である |
| `Minimal.mem_combos` | `combos n size` は、大きさ `size` の添字の集合をちょうど並べる |
| `Minimal.sublist_range_iff` | `List.range n` の部分列であることと、`n` 未満の増加列であることは同値である |

`mem_minimalSets` と `exists_small_iff` は、`pred` が上に閉じていることを仮定しません。極小を「`pred` を満たす真部分集合がない」と定めると、上方閉包なしでも手順は極小の集合をちょうど返します。上方閉包が要るのは、結果が `pred` 自体を表すこと (`pred_iff_covered`) を言うときです。

証明は、大きさ `s` を処理し終えた時点の不変条件 `Inv` に頼ります。見つけた集合はすべて極小で `s` より小さく、`pred` を満たす `s` より小さい添字の集合は、見つけたどれかを含みます。極小の集合が存在することを別に示す必要はありません。

### Rust との橋

形が同じです。Rust の `minimal_sets` と Lean の `minimalSets` は、大きさの範囲、組み合わせの順序、`covered` の判定、足す条件が 1 行ずつ対応します。組み合わせの作り方だけが違います。Rust は添字の配列を次の組み合わせへ進め、Lean は再帰で列を作ります。どちらも辞書順で、`combos 4 2` の例と Rust のテストが順序を確かめます。

照合もあります。`minimal.rs` のテストは、Rust の結果を総当たりの仕様と比べます。総当たりは「`pred` を満たし、`pred` を満たす真部分集合がない、大きさ k 以下の集合を、大きさと辞書順に並べたもの」で、`IsMinimal` と同じ定義です。ランダムな上に閉じた述語に加え、定理が上方閉包を仮定しないので、ランダムな任意の述語でも比べます。`k` は `n` を超える値まで動かします。

## 決定木からの取り出し

<!-- constrained-by ../../docs/roadmap.md#p13-最小カットセットを-bdd-から取り出す -->
<!-- derived-from #最小集合の列挙 -->

[`Infracle/CutTree.lean`](./Infracle/CutTree.lean) は、BDD から最小集合を取り出す再帰 (Rauzy の最小解の再帰) を決定木の上で定義し、その答えが [最小集合の列挙](#最小集合の列挙) の仕様とちょうど一致することを証明します。

### 表し方

- **決定木** `Tree` は、葉 (`leaf true` か `leaf false`) か、節 `node e lo hi` です。節は事象 `e` を調べ、`e` が稼働していれば `lo` へ、故障していれば `hi` へ進みます。節の共有がない BDD です。
- `Tree.eval t F` は、故障の割り当て `F` の下での値です。`Tree.pred t S` は、`S` の事象を故障させたときの値で、`minimalSets` に渡す述語と同じ形です。
- **読み 1 回** (`Tree.Ordered`) は、どの道でも同じ事象を 2 回調べないことです。調べる順は道ごとに違ってかまいません。`Tree.Bounded n t` は、調べる事象がすべて `n` 未満の添字であることです。
- **再帰** `minsol t k` は次のとおりです。
  - 葉 `true` は `[[]]`、葉 `false` は `[]` です。
  - 上限 `0` の節は、何も故障させずに木が真なら `[[]]`、そうでなければ `[]` です。
  - 上限 `k + 1` の節 `node e lo hi` は、`lo` の答え `A = minsol lo (k + 1)` に、`hi` の答え `minsol hi k` のうち `A` のどれも含まない集合へ `e` を足したものを続けます。含むかどうかは F2 と同じ `covered` で判定します。`e` は増加列の位置に挿入します (`ins`)。

### 定理

| Lean の名前 | 主張 |
|---|---|
| `CutTree.mem_minsol` | 読み 1 回で、事象が `n` 未満の木について、`S ∈ minsol t k ↔ IsMinimal n t.pred S ∧ S.length ≤ k`。木の関数に仮定を置かない |
| `CutTree.mem_minsol_iff_mem_minimalSets` | 同じ木について、`S ∈ minsol t k ↔ S ∈ minimalSets n k t.pred`。再帰と F2 の手順は同じ集合を返す |
| `CutTree.mem_minsol_iff_of_represents` | 木が添字の集合の上で `pred` と一致すれば、`S ∈ minsol t k ↔ S ∈ minimalSets n k pred` |
| `CutTree.exists_small_iff` | `m ≤ k` のとき、答えに大きさ `m` 以下の集合があることと、木を真にする大きさ `m` 以下の添字の集合があることは同値である。`tolerates` の判定の根拠 |
| `CutTree.pred_iff_covered` | 木が単調なら (`Tree.Monotone`)、大きさ k 以下の添字の集合で木が真であることと、答えのどれかを含むことは同値である |
| `CutTree.covered_minsol_iff` | 木が単調なら、大きさ k 以下の添字の集合 `s` について、`covered (minsol t k) s` と `t.pred s` は同値である |
| `CutTree.Tree.monotone_lo` | 単調な木の節 `node e lo hi` で `lo` が `e` を調べなければ、`lo` も単調である |

一致は集合としての一致です。並び順と重複がないことは証明していません。順は Rust が取り出したあとに並べ直します。

### 単調性と読み 1 回

段 L2 の計画は単調性を仮定するものでしたが、`mem_minsol` は単調性を使いません。`e` を含む答えの真部分集合は、`e` を含めば `hi` の極小性で、含まなければ `covered` の判定で除かれます。`hi` の集合は大きさ `k` 以下なので、その部分集合を止める `lo` の極小の集合は `A` に入っているからです。

単調性が要るのは次の 2 か所です。

- 答えが関数そのものを表すこと (`pred_iff_covered`)。F2 の `Minimal.pred_iff_covered` と同じです。木「事象 0 が稼働していれば真」の答えは `[[]]` ですが、0 を故障させた木は偽です (`CutTree.lean` の `decide` の例)。
- `covered` の判定を「`lo` が `s` で偽」という評価に置き換える場合。単調なら 2 つは一致します。`Tree.monotone_lo` で `lo` が単調になり、`covered_minsol_iff` を `lo` に使います。単調でなければ一致しません。`node 0 (x1 ∧ ¬x2) (x1 ∧ x2)` で、評価で判定すると極小でない `{0, 1, 2}` が答えに入ります。

読み 1 回は要ります。事象 0 を 1 つの道で 2 回調べる、常に偽の木 `node 0 false (node 0 true false)` で、再帰は `[[0]]` を返します (`decide` の例)。

### Rust との橋

次のことは証明の外にあり、Rust の側で確かめます。

- 節の共有と、(節、残りの大きさ) によるメモ。共有した節の答えは、共有をほどいた決定木の同じ部分木の答えと同じはずですが、証明していません。
- Rust の BDD が、回路の止める関数 (`Circuit.Stops`) を表すこと。`mem_minsol_iff_of_represents` の仮定に当たります。
- BDD の変数と、事象の添字の対応。

## 侵害の閉包

<!-- constrained-by ../../docs/compromise.md#計算 -->

[`Infracle/Reach.lean`](./Infracle/Reach.lean) は、頂点を絞った到達と、侵害の閉包 ([compromise.rs](../../crates/infracle-core/src/compromise.rs) の `closure`) の単調性を証明します。

### 頂点を絞った到達

有限のグラフを、後続の関数 `succ : V → List V` と、すべての後続を含む頂点の列 `univ` で表します。`Graph.Reach succ ok s v` は、`s` から、`ok` を通る頂点にだけ入って `v` に着けることです。始点は `ok` によらず着いています。Rust の `closure` も、始点の `Origin` を絞りません。

`Graph.closure succ ok univ s` は、同じ集合を不動点として計算します。`{s}` から始め、`ok` を通り、集合の中に前の頂点を持つ頂点を足すことを、`univ.length` 回繰り返します。結果は `V → Bool` の所属関数です。各回で不動点に達していなければ `univ` の頂点が 1 つ以上増えるので、`univ.length` 回で不動点に達します (`closure_fixed`)。

### 足場のゲーム

`Game P C` は、足場 `P` と部品 `C` の上の探索です。

- `moves p` は、`p` から 1 手で着ける足場です。乗っ取ってよい部品の集合を引数に取りません。経路、ファイアウォール、中継 (`keepsSource`、`passthrough`) は、すべて `moves` の中にあり、具体的には定義しません。S3 のチャネルは、この commit の Rust にはまだありません。[チャネルの規則](../../docs/compromise.md#チャネルの規則)では、送れる者と配られる者は足場だけで決まり、乗っ取ってよい部品の集合を読まないので、チャネルの手も `moves` に入ります。
- `owned p = some c` は、`p` が `Position::Owned(c)` であることです。
- `enter allowed q` は、`q` に入ってよいかです。`owned q = some c` なら `allowed c`、そうでなければ真です。Rust の `closure` の絞り込みと同じです。
- `reach allowed o` は `Graph.closure moves (enter allowed) univ o`、`breaks hit allowed o` は着いた足場のどれかが標的に `hit` することです。`hit` も `allowed` を引数に取りません。Rust の `hits` と同じです。

`allowed` を読むのは `enter` だけで、`moves` と `hit` は読みません。この形が、単調性の仮定そのものです。

### 定理

| Lean の名前 | 主張 |
|---|---|
| `Graph.Reach.mono` | `ok ≤ ok'` なら、`ok` で着ける頂点は `ok'` でも着ける |
| `Graph.closure_iff` | 始点とすべての後続が `univ` にあれば、`closure` の所属は `Reach` と同値である |
| `Graph.closure_mono` | `ok ≤ ok'` なら、`closure` も単調である。グラフに仮定を置かない |
| `Game.reach_iff` | 侵害の閉包は、`enter allowed` で絞った `Reach` と同値である |
| `Game.reach_mono` | 乗っ取ってよい部品を増やしても、着ける足場は減らない |
| `Game.breaks_mono` | 乗っ取ってよい部品を増やしても、標的に届くことは変わらない |
| `Game.breaks_restrict` | `A ⊆ U` で、`K` が `U` の閉包に `Owned` として現れる部品をすべて含むとき、`A` で標的に届くなら、`A ∩ K` でも届く。Rust では `U` は乗っ取れる部品のすべて、`K` は候補である。候補の外の部品を使う集合は、候補に絞っても届くので、判定 (`exists_small_iff`) は候補の上だけで正しい |
| `Game.minimal_owned_in_closure_all` | 極小の侵害集合 (`MinimalBreak`) の部品は、すべてを乗っ取ってよいときの閉包のどこかで `Owned` として現れる |
| `Game.breaksIdx_upClosed` | 候補の列 `cand` の添字の集合 `S` に対する述語「`S` の部品を乗っ取ってよければ標的に届く」は、上に閉じている |

`minimal_owned_in_closure_all` の証明は次のとおりです。極小の集合 `A` の部品 `c` が、すべてを許した閉包のどこにも `Owned` として現れないとします。`A` で着ける足場は、単調性から、すべてを許しても着けます。だから `A` で着ける道は `Owned(c)` に入りません。`A` から `c` を除いても、同じ道で同じ足場に着き、標的に届きます。これは `A` の極小性に反します。

`breaksIdx_upClosed` は、`compromise.rs` が `minimal_sets` に渡す述語が上に閉じていることを示します。したがって `Minimal.pred_iff_covered` がそのまま使えます。

### Rust との橋

`compromise.rs` の `closure` は、深さ優先の探索で、`seen` に足場を集めます。Lean の `closure` は、同じ集合を不動点として計算します。2 つが同じ集合を返すことは、文章での議論です。どちらも `Reach` の集合を返し、Lean の側は `closure_iff` で証明しました。呼び出し側は集合しか使いません (標的に届くか、`Owned` の部品を候補にするか)。

## 例

[`Infracle/Examples.lean`](./Infracle/Examples.lean) は、基本事象 5 つ、ゲート 18 個の回路を作り、サービスのレベルを `decide +kernel` で確かめます。定理が見逃す誤り (比較の向きの取り違え、しきい値の 1 のずれ) を捕まえるためです。確かめる内容は次のとおりです。

- 何も故障していなければ `up`。
- 2 台の VM のうち 1 台が故障しても `up`。両方が故障すれば `down`。
- soft のキャッシュだけが故障すれば `degraded`。プロトタイプの `survives(Checkout, LoseCache)` と同じです。キャッシュと VM 2 台が故障すれば `down` で、soft の欠けは hard の欠けを隠しません。
- 2 台の VM が同じゾーンに置かれているとき、ゾーンの故障で両方が止まり `down` です。ゾーンに置かれていない 3 台目の VM があれば `up` です。
- `degraded_below 2` のロールは、VM が 1 台欠けると `degraded` です。
- `degraded_below 2` を付けたフェイルオーバーロール (`failover 1 1`) は、スタンバイを失うと `degraded`、2 台とも失うと `down` です。同じメンバーの `atLeast 1 1` と、どの故障集合でもレベルと構造関数が等しいことも確かめます。
- soft 依存を失ったメンバーは `needs` に数えますが、`up` のメンバーには数えません。

間違った期待値を書くと、ビルドが失敗することを確かめてあります。

## 証明が扱わないこと

- **Rust の実装がこの Lean の定義と一致すること。** この証明は、ここで定義した回路と評価について成り立ちます。`infracle-core` の `Circuit` が同じ意味を持つことは、`level-oracle` の答え ([Rust との照合](#rust-との照合)) を使った P4 のテストで確かめます。
- **モデルから回路を作る変換。** 名前解決、`--basis sla` での崩し方、`Failover` ゲートの読み替えは定義していません。上のノードとゲートの対応表は文章です。
- **`Failover` ゲートの時相の読み。** 静的な読みは `failover` ゲートとして定義し、`atLeast k spare` と同じであることを `Gate.failover_static` で証明しました。時相の検査が `Failover` を状態 (切り替え、フェンシング) として読む部分は扱いません。
- **確率と BDD。** 稼働率の計算、BDD への変換の正しさは扱いません。構造関数が単調であることだけを示します。
- **`degraded` の意味づけが設計に合っているか。** 証明するのは、レベルの定義が 2 つの構造関数と整合することです。soft の先が `degraded` のとき依存元も `degraded` にする、`up` に `m` 個を求める、といった選択が運用で正しいかは、この証明の外です。
- **`needs` がメンバー数を超える回路。** `atLeast 3 0 [a, b]` は常に `down` で、定理はこの回路にも成り立ちます。`RoleUnderfilled` のような静的検査は Rust の仕事です。同じく、`m` がメンバー数を超えるロールは `up` になれません。
- **評価の速さ。** `Circuit.eval` は、共有されたゲートを参照のたびに評価し直します。証明のための定義で、評価器ではありません。評価器は Rust にあります。例を `decide +kernel` で確かめるのは、このためです。
- **侵害の 1 手の中身。** 経路、ファイアウォール、中継が運ぶ送信元は `Game.moves` の中にあり、定義していません。`moves` と `hits` が乗っ取ってよい部品の集合を読まないことは、Rust を読んで確かめた事実で、定理ではありません。チャネルは Rust にまだなく、文書の規則から `moves` に入ると判断しました。
- **集合の大きさ。** `breaks_restrict` は `A ∩ K ⊆ A` を言いますが、部品の集合を `C → Bool` で表すので、大きさは数えません。「部分集合は大きくない」ことは文章での議論です。
- **深さ優先の探索と不動点が同じ集合を返すこと。** 文章での議論です。[侵害の閉包](#侵害の閉包)を参照してください。
- **添字と部品の対応。** Rust は候補の部品を名前の順に並べ、添字の集合を部品の集合に写し、結果を名前の順に並べ直します。この並べ替えは定義していません。`breaksIdx_upClosed` は、添字の上の述語が上に閉じていることだけを示します。
- **カットセットの述語。** P13 から、`analysis.rs` の `cut_sets` は BDD から取り出します。BDD が回路の止める関数を表すこと、BDD の変数と事象の対応、候補を名前の順に並べることは定義していません。Rust の側では、`bdd.rs` の `false_sets_are_the_minimal_sets_of_the_circuit` が回路の評価と照らします。
- **BDD の共有とメモ。** `minsol` は共有のない決定木の上の再帰です。節の共有、(節、残りの大きさ) によるメモ、Rust の BDD が回路の止める関数を表すことは、[決定木からの取り出し](#決定木からの取り出し)の「Rust との橋」に挙げたとおり、証明の外です。
- **信頼の基盤。** Lean のカーネルと、標準の公理 `propext` と `Quot.sound` です。

## RTO の単調性と判定の正しさ (F4)

<!-- derived-from ../../docs/formal.md#rto -->
<!-- derived-from ../../docs/rto.md#復旧時刻の計算 -->
<!-- derived-from ../../docs/rto.md#判定 -->
<!-- derived-from ../../docs/roadmap.md#f4-rto-の単調性と判定の正しさの証明 -->

[`Infracle/Recovery.lean`](./Infracle/Recovery.lean) は、`crates/infracle-core/src/recovery.rs` の `Solver::solve` が計算する復旧時刻 `T` を、表の行ごとに写した定義です。猶予のある依存 `soft(X, g)` の行 (P24、[delayed.md](../../docs/delayed.md)) は写していません。ほかのファイルに依存しません。名前は `Infracle.Recovery.` を省いて書きます。

### 定義と Rust の対応

| Lean | Rust (`recovery.rs`) | 内容 |
|---|---|---|
| `Time` (`fin t`, `never`) | `Time` (`At`, `Never`) | 時刻。`never` が最大 |
| `maxList` | `largest` (149) | 最大。空なら 0 |
| `minList` | `flow` (317)、`restoration` (280) の `best` | 最小。空なら `never` |
| `kth k` | `solve` の `Node::Role` (217) の並べ替えと `nth(needs - 1)` | k 番目に小さい値。k 個に足りなければ `never` |
| `Gate.domain` | `Node::Domain` (196) | 自身の修理と親の最大 |
| `Gate.component` | `Node::Component` (203) | 自身、置かれたドメイン、hard の `requires`、属するデータを失ったロールの復元の最大 |
| `Gate.role` と `Pick.kOfN` | `Node::Role` (217) | k 番目のメンバーと hard の `requires` の最大 |
| `Gate.role` と `Pick.failover` | `failover` (352) | `min(T(primary), min(T(standby) + switchover))` と hard の `requires` の最大 |
| `Gate.service` | `Node::Service` (239) | hard の `requires` の最大 |
| `Gate.network` | `Node::Network` (243) | 自身 (事象があれば)、ドメイン、`partOf` の最大 |
| `Gate.link` | `Node::Link` (256) | 自身とドメインの最大 |
| `Gate.flow` | `flow` (317) | 道ごとの最大の、道についての最小 |
| `Gate.zero` | `Node::Scenario`、`Node::Firewall` | 0 |
| `Model.restoration` | `restoration` (280) | 使えるバックアップについて `min(T(b) + restore(b))`。そのロールが計算中 (`active`) なら `never` |
| `Model.solve`、`Model.time` | `Solver::solve` (188) | 計算中のロールの集合 `A` と、残りの段数 (fuel) を持つ再帰 |
| `Model.judge` | `judge` (503) | `T_bound ≤ obj` なら met、`T_free > obj` なら unmet、それ以外は waiting |

復元を除いた構造は非巡回で、`Net` はノードを位相順に並べます。`Infracle/Circuit.lean` と同じ形です。復元だけが位相順をさかのぼります (バックアップがロールを `requires` できるため)。そこで `Model.solve` は、ロールの復元の時刻を環境 `Fin k → Time` として外から渡し、その環境を 1 段少ない fuel と、そのロールを足した `A` で再帰的に作ります。

### 定理

| Lean の名前 | 主張 |
|---|---|
| `Model.time_mono` | 修理と復元の入力を点ごとに遅くしても、どのノードの `T` も早くならない |
| `Model.solve_mono` | 同じことが、任意の fuel と計算中の集合 `A` で成り立つ。「自分を待つ復元は `never`」という切り方を含む |
| `Net.eval_mono` | 復元の時刻を固定した、構造の上での単調性 |
| `Model.solve_fuel` | 計算中でないロールの数以上の fuel があれば、fuel の量は結果を変えない |
| `Model.time_eq_solve` | `time` は、ロールの数以上の任意の fuel での `solve` に等しい |
| `Model.sandwich` | 仕様が許すどの入力 `x` でも `T(free) ≤ T(x) ≤ T(bound)` |
| `Model.judge_met_sound` | met なら、`bound` の入力以下のどの入力でも `T ≤ obj` |
| `Model.judge_unmet_sound` | unmet なら、`free` の入力以上のどの入力でも `T > obj` |
| `Model.judge_waiting_undecided` | waiting なら、仕様が許す入力で目標を満たすものと満たさないものが両方ある |
| `Model.late_mono` | never にする集合を広げると `T` は遅くなる。`judge` の `RepairUnbounded` の事象選び (`PIVOT_LIMIT`、450) が読む `late` は単調 |
| `kth_le_fin_iff` | `kth k l ≤ t` は、`l` のうち `t` 以下の値が k 個以上あることと同値 |
| `Net.time_le_iff_up` | failover のないモデルでは、`T(i) ≤ t` は、「事象 `e` は修理時刻以降に稼働、復元は終わった時刻以降に完了」とした構造関数が時刻 `t` で真であることと同値 |

単調性で「自分を待つ復元は `never`」の切り方が問題にならない理由は、切るかどうかが計算中の集合 `A` だけで決まり、時刻に依存しないからです。`solve_mono` は `A` を固定して fuel について帰納法で示します。

`Spec` は入力ごとに、上限があるもの (`some v`: 故障した事象の `maxRepair`、故障していない事象の 0、バックアップの `maxRestore`) と、上限のないもの (`none`) を表します。`Spec.Admits x` は、上限のある入力が `v` に等しく、上限のない入力は任意であることです。`judge` が 1 つのバックアップの修理と復元に同じ値を使う場合も、別の値を使う場合も含みます。

`Net.time_le_iff_up` の構造関数 `Net.up` は、この Lean ファイルの中の定義で、`Infracle/Structure.lean` の `Circuit.sf` そのものではありません。各行は `Mode.core` のゲートに読めます (入力の `and`、k-of-n ロールの `atLeast k`、接続は道ごとの `and` の `or`)。この読み替えは文章で、定理ではありません。

例として、バックアップが自分のロールを `requires` する手書きのモデル (作業前の確かめの手書きモデル 0) で、切り方が `never` を返し、もう 1 つのバックアップから復元することを `decide +kernel` で確かめます。期待値を変えるとビルドが失敗することを確かめてあります。

### 時刻を自然数にしてよい理由

Rust の時刻は 0 以上の有理数です。1 つのモデルと 1 つの入力の組に現れる数 (修理時刻、復元時刻、`switchover`、目標) は有限個なので、その分母の公倍数 `D` を掛けるとすべて自然数になります。`x ↦ D·x` は順序と和を保ち、`Never` を `Never` に写します。`T` は最大、最小、k 番目、和だけでできているので、この写像と交換します。したがって、2 つの入力の組についての主張 (単調性、挟み込み、判定) は、有理数で反例があれば自然数でも反例があります。

### Rust と定義の対応で、証明していないこと

- **メモと切り方。** Rust は `memo` と `restored` に結果を残し、切り方に頼った結果 (`cuts` が増えたもの) は残しません。Lean の定義はメモを持ちません。両者が同じ値を返す理由は、次の議論です (証明ではありません)。残した結果は計算中のロールに一度も当たっていない。その計算が通ったロールの復元は、すべて `restored` に残っているので、二度と計算中になりません。したがって、あとでその結果を読むどの文脈でも、計算中の集合はその計算が通ったロールと交わらず、Lean の `solve` は同じ値を返します。
- **時刻以外の出力。** `Cause` と経路の深さは、同じ時刻の候補のどれを選ぶかだけを決め、時刻を変えません。Lean は時刻だけを定義します。`Solver::path` は扱いません。
- **静的な入力。** `estimate` 基底の構造、hard の依存の選び方、データを失ったロール (`lost`)、使えるバックアップ (`loss::usable_backups`) は、モデルを作る側で決まる入力として扱います。これらの計算は証明していません。
- **k 番目の定義。** Lean の `kth` は「k 個の部分列の最大の最小」です。並べ替えて k 番目を取ることと同じですが、その同値は証明していません (`kth_le_fin_iff` と例で確かめます)。`needs` が 0 のロールは、Lean では 0、Rust では `needs - 1` の桁あふれです。検査がこのロールを通すかは確かめていません。
- **unmet の前提。** unmet は、上限のある事象がちょうど `maxRepair` に戻るとしたときの主張です (`judge_unmet_sound` は `free` の入力以上の入力について述べます)。met は、上限のある事象が `maxRepair` より早く戻る場合も含みます。
- **`RepairUnbounded` の事象の列挙。** `late_mono` は `late` が単調であることだけを示します。列挙が全部を拾うこと、`PIVOT_LIMIT` を超えたときにすべてを出すこと、`mttr` での平均時刻は扱いません。
- **failover を含む構造関数との対応。** `Net.time_le_iff_up` は failover のないモデルだけです。standby は `t - switchover` の時刻で数えるので、1 つの時刻の構造関数になりません。

### Rust の常設のテスト

`crates/infracle-core/src/recovery/monotone.rs` の `recovery_is_monotone_and_judge_is_sound` が、作業前の確かめを常設にしたテストです。手書きの 3 モデルと 150 個のランダムなモデルで、次を確かめます。

- 修理または復元の入力を 1 つ遅くしても (大きい値、わずかに大きい値、`Never`)、サービスの時刻は早くならない。修理の入力には、ドメイン、コンポーネント、事象を持つネットワーク、回線を含む。
- `free ≤ T ≤ bound` が、上限のない入力のランダムな値で成り立つ。met の時刻は `bound`、unmet の時刻は `free` に等しく、met ならどの値でも目標以下、unmet ならどの値でも目標を超える。
- never にする集合 `A ⊆ A'` で `T(A) ≤ T(A')`。

生成器は、作業前の確かめが試していないネットワーク、回線、接続を足しました (`partOf` を持つサブネット、`estimate` と `maxRepair` を持つネットワーク、1 から 3 本の道を持つ接続を、サービス、ロール、コンポーネントが `requires` する)。生成器が場合を取りこぼすとテストが失敗するように、主な数 (接続がサービスに届くモデル、切り方が起きた場合、データを失ったロール、met、unmet、waiting の数など) が 0 でないことを確かめます。
