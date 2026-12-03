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

Mathlib は使いません。Lean 4 の標準ライブラリだけで書いています。

## ビルドと検査

Lean のツールチェーンは [`lean-toolchain`](./lean-toolchain) が固定します (`leanprover/lean4:v4.36.0`)。

```text
cd proofs/lean
lake build                          # 定理、例、公理の検査をまとめてビルドする
lake env lean CheckAxioms.lean      # 主定理ごとに #print axioms を出す
```

`lake build` は `Infracle` (定義、定理、例) と `CheckAxioms` をビルドします。どちらかが失敗すると終了コードは 0 になりません。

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
| [`CheckAxioms.lean`](./CheckAxioms.lean) | 主定理の公理の検査 |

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
- `Circuit E n` は、`empty` から `push` でゲートを 1 つずつ足して作る、`n` 個のゲートの回路です。

`n` 番目に足すゲートが参照できるのは、手前の `n` 個だけです (`Fin n`)。したがって閉路は書けません。1 つのゲートを複数の親が参照できるので、共有された依存を 2 回数える誤りは起きません。

`Circuit.eval` は、ゲートを手前から順に評価します。ゲートの読み方 `step` を引数に取ります。構造関数とレベルは、同じ `eval` に別の `step` を渡した結果です。

`Circuit.All P c` は、回路 `c` のすべてのゲートが性質 `P` を満たすことです。`Gate.NoSpare` は、ゲートが容量の余裕を持たないこと (`atLeast` なら `spare = 0`) です。`Circuit.NoSpare c` は、`c` のすべてのゲートが `Gate.NoSpare` であること、つまり `degraded_below` を使わない回路です。

`atLeast` の `spare` を `k` との差で持つのは、`k ≤ m` を型で保証するためです。`m < k` の回路は書けません。DSL の `degraded_below m` は `spare = m - k` に当たります。

### 設計のノードとゲートの対応

設計の[ノードごとの稼働条件](../../docs/design.md#意味論の核-基本事象と構造関数)は、次のゲートで表せます。この対応は文章で、Lean の定理ではありません。

| ノード | ゲート |
|---|---|
| `domain` | 自身の `event` ゲートと親ドメインのゲートを hard で束ねる `and` |
| `component` | 自身の `event`、`in` で置かれたドメイン、hard の `requires` の先を束ねる `and`。`requires <Role> soft` は `soft = true` の辺にする |
| `role` | `fulfils` 節で名前を挙げるコンポーネントを `members` にした `atLeast needs spare` と、`requires` の先を束ねる `and` |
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
| `Circuit.eval_rel` | 2 つの評価が、ゲートごとに関係を保つなら、回路全体でも関係を保つ。性質 1、3、4 は、この帰納法を 1 回使い、ゲートごとの補題を示すだけで済む |

性質 2 は、性質 1、3、4 から導きます。レベルは「`degraded` 以上か」と「`up` か」の 2 つの事実で決まり、どちらも故障集合について単調だからです。

### 最小カットセット列挙への使い方

最小カットセットを大きさの昇順に列挙する手順 (`cuts`) は、`stops_upward_closed` に頼ります。すでに見つけたカットセットを含む候補は、ゲートを止めますが最小ではないので、読み飛ばせます。ゲートを止める集合を、大きさ `n` から `n + 1` に広げても、止まったままです。

この補題が言うのは上方閉包だけです。最小カットセットの存在や、列挙が全部を拾うことは、まだ証明していません。

## 例

[`Infracle/Examples.lean`](./Infracle/Examples.lean) は、基本事象 5 つ、ゲート 16 個の回路を作り、サービスのレベルを `decide +kernel` で確かめます。定理が見逃す誤り (比較の向きの取り違え、しきい値の 1 のずれ) を捕まえるためです。確かめる内容は次のとおりです。

- 何も故障していなければ `up`。
- 2 台の VM のうち 1 台が故障しても `up`。両方が故障すれば `down`。
- soft のキャッシュだけが故障すれば `degraded`。プロトタイプの `survives(Checkout, LoseCache)` と同じです。キャッシュと VM 2 台が故障すれば `down` で、soft の欠けは hard の欠けを隠しません。
- 2 台の VM が同じゾーンに置かれているとき、ゾーンの故障で両方が止まり `down` です。ゾーンに置かれていない 3 台目の VM があれば `up` です。
- `degraded_below 2` のロールは、VM が 1 台欠けると `degraded` です。
- soft 依存を失ったメンバーは `needs` に数えますが、`up` のメンバーには数えません。

間違った期待値を書くと、ビルドが失敗することを確かめてあります。

## 証明が扱わないこと

- **Rust の実装がこの Lean の定義と一致すること。** この証明は、ここで定義した回路と評価について成り立ちます。`infracle-core` の `Circuit` が同じ意味を持つことは、P4 のプロパティテストで確かめます。
- **モデルから回路を作る変換。** 名前解決、`--basis sla` での崩し方、`Failover` ゲートの読み替えは定義していません。上のノードとゲートの対応表は文章です。
- **`Failover` ゲート。** 静的な検査は `Failover` を `AtLeast { k: needs }` として読みます。この証明はその読み方の後の回路を扱います。時相の検査が `Failover` を状態として読む部分は P3 の範囲です。
- **確率と BDD。** 稼働率の計算、BDD への変換の正しさは扱いません。構造関数が単調であることだけを示します。
- **カットセット列挙の完全性。** 上方閉包だけを証明しました。
- **`degraded` の意味づけが設計に合っているか。** 証明するのは、レベルの定義が 2 つの構造関数と整合することです。soft の先が `degraded` のとき依存元も `degraded` にする、`up` に `m` 個を求める、といった選択が運用で正しいかは、この証明の外です。
- **`needs` がメンバー数を超える回路。** `atLeast 3 0 [a, b]` は常に `down` で、定理はこの回路にも成り立ちます。`RoleUnderfilled` のような静的検査は Rust の仕事です。同じく、`m` がメンバー数を超えるロールは `up` になれません。
- **評価の速さ。** `Circuit.eval` は、共有されたゲートを参照のたびに評価し直します。証明のための定義で、評価器ではありません。評価器は Rust にあります。例を `decide +kernel` で確かめるのは、このためです。
- **信頼の基盤。** Lean のカーネルと、標準の公理 `propext` と `Quot.sound` です。
