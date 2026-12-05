# 縮退の実装設計

<!-- constrained-by ../proofs/lean/README.md#レベル -->
<!-- constrained-by ./roadmap.md#共通の形 -->

この文書は、ロードマップ P4 で Rust に入れる縮退の意味論を定めます。意味論は [Lean 4 の証明](../proofs/lean/README.md) が定義したものそのままです。Rust 側で新しい意味を足すことはしません。足す必要が出たら、先に Lean の定義と定理を直します。

## いま縮退をどう出しているか

P1 の `survives` は、hard 依存だけの回路と、soft 依存も hard とみなす回路を両方評価し、その組から `up`、`degraded`、`down` を決めています。Lean の `level_eq_ite` は、容量の余裕がないモデルでこの読み方がレベルと一致することを示しています。容量の余裕を入れると、2 回の評価では `up` を判定できません。`up` には、各ロールが余裕の台数まで稼働していることが要るからです (Lean の `level_eq_up_iff`)。

## 言語への追加

<!-- constrained-by #いま縮退をどう出しているか -->

ロールに項目 `degradedBelow: m` を加えます。稼働しているメンバーが `m` 台未満なら、ロールは `needs` を満たしていても `degraded` です。

```text
const AppTier: Role = { label: "注文 API", needs: 1, degradedBelow: 2 }
```

- `m` は `needs` 以上でなければなりません。違反は `DegradedBelowUnderNeeds` エラーです。Lean は `m = k + spare` と書くことで、この条件を型で保証しています。
- `m` がメンバー数を超えるロールは、決して `up` になりません。これは `DegradedBelowUnreachable` 警告です。
- 項目がなければ `m = needs` で、容量の縮退はありません。

`mode: "failover"` のロールも同じ項目を持てます。静的な検査では、`needs: k` のフェイルオーバーロールを `atLeast k (m - k)` として読みます。F3 で `Gate::Failover` が `k` を持つようになったので、`spare = m - k` を足すだけです。`degradedBelow: 2` を付けたフェイルオーバーロールは、スタンバイを失うと `degraded` になります。冗長を失ったことが、停止する前に出力に現れます。

## Rust の変更

<!-- constrained-by #言語への追加 -->

- 回路は基底ごとに 1 つだけ作ります。Lean の `Circuit` と同じく、`And` の辺は soft かどうかを持ち、`AtLeast` と `Failover` は `spare` を持ちます。いまの「hard だけの回路」と「soft を hard とみなす回路」の 2 本と `SoftMode` はなくなります。
- 読み方は評価のときに選びます。構造関数と BDD は Lean の `Mode` (`Core`、`Full`) を引数に取ります。`Core` は soft の辺を読まず、`AtLeast` に `k` 台を求めます。`Full` は soft の辺も読み、`k + spare` 台を求めます。`Mode.softHard` は Rust には要りません。
- カットセット、`absorbed`、`vacuous`、BDD の変数は、`Mode::Core` で届く事象だけを見ます。soft の辺だけで届く事象を数えると、`bounds:` の行や `not decided` の境目が変わるからです。
- `Circuit::level(root, down)` を加えます。Lean の `Circuit.level` を、ゲートごとに同じ式で写します。`RoleOverride` は受け取りません。時相の探索器がレベルを読まないことを、型で守ります。
- `survives` は `level` を直接出します。2 回の評価はやめます。
- `avail` の `full (soft deps up)` の行は、`Mode.full` の回路の確率に置き換え、`fully up` と表示します。Lean の `level_eq_up_iff` により、これはレベルが `up` である確率です。
- SLO 判定は `Mode::Core` の読み方のままです。縮退はサービスが動いている状態なので、SLO の停止には数えません。
- `--basis sla` で `sla` を持つロールは 1 つの事象に畳まれるので、`degradedBelow` を読めません。黙って `up` と答えず、読まれない句として警告を出します。

**判定は変わりません。** `degraded` は `survives` で met です。`up` を求める表明はないので、`degradedBelow` を書いても met と unmet は 1 つも入れ替わりません。変わるのは、`survives` が出すレベルと、`avail` の `fully up` の確率です。冗長を失ったことを判定で止めたい場合は、`up` を求める表明を別に足す必要があります。それはこの段の範囲外です。

時相の探索器 (P3) は、この段階ではレベルを読みません。フェイルオーバーの状態遷移とレベルを組み合わせるには、Lean の定義に `Failover` の状態を足す必要があるからです。

## 一致の確かめ方

<!-- constrained-by #rust-の変更 -->

Rust の実装が Lean の定義と一致することは、Lean の証明の外にあります。次の 2 つで確かめます。

1. **Lean の評価器との照合。** `proofs/lean` に実行ファイル `level-oracle` があります。回路と故障集合を JSON で受け取り、各ゲートの `Circuit.level` と、`Mode.core` と `Mode.full` の `Circuit.sf` を出します。スクリプト `proofs/lean/scripts/gen-level-oracle` が、シードを固定した乱数で小さな回路を 300 個作り、この実行ファイルの答えと合わせて `proofs/lean/oracle/level.json` に書きます。Rust のテストはこのファイルを読み、`Circuit::level` と構造関数の結果を照合します。形は [Lean の README](../proofs/lean/README.md#rust-との照合) にあります。Lean の `Circuit.eval` は共有ゲートを再評価するので、回路は 20 ゲートに抑えます。
2. **定理の写し。** 同じ乱数の回路で、`level >= degraded` と `Mode.core` の構造関数、`level == up` と `Mode.full` の構造関数の同値を確かめます。故障集合を 1 つ増やしてレベルが上がらないこと (単調性) も確かめます。

1 は定義の一致を、2 は Rust の 2 つの評価経路 (構造関数と BDD、レベル) の整合を確かめます。どちらかが落ちたら、Rust を直します。Lean の定義を変えるのは、意味論そのものを変えると決めたときだけです。

## 実装するかどうか

operator の方針は「必要に応じて実装する」です。`degradedBelow` が必要になるのは、冗長を失った状態を停止とは別に検出したいときです。checkout のサンプルでは、1a 全断で `survives` が `degraded` を返しますが、これは soft 依存のキャッシュによるものです。アプリ層の冗長が 1 台に減ったことは、いまの出力には現れません。この区別が要る構成が出てきた時点で P4 を始めます。
