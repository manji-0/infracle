# 縮退の実装設計

<!-- constrained-by ../proofs/lean/README.md#レベル -->
<!-- constrained-by ./roadmap.md#共通の形 -->

この文書は、ロードマップ P4 で Rust に入れる縮退の意味論を定めます。意味論は [Lean 4 の証明](../proofs/lean/README.md) が定義したものそのままです。Rust 側で新しい意味を足すことはしません。足す必要が出たら、先に Lean の定義と定理を直します。

## いま縮退をどう出しているか

`survives` は、回路の `Circuit::level` を 1 回評価して `up`、`degraded`、`down` を出します。かつての、hard だけの回路と soft も hard とみなす回路の 2 回の評価は、もうありません。Lean の `level_eq_ite` は、容量の余裕がないモデルで 2 回の評価がレベルと一致することを示していました。余裕を入れると 2 回の評価では `up` を判定できません。`up` には、各ロールが余裕の台数まで稼働していることが要るからです (Lean の `level_eq_up_iff`)。

容量の余裕は、ロールの項目 `degradedBelow` から来ます。ロールの `AtLeast` と `Failover` のゲートが `spare = degradedBelow - needs` を持ち、項目がなければ `spare = 0` です。レベルの定義は次の 3 点です。

- `down` は `Mode::Core` の構造関数が偽です。
- `degraded` は `Mode::Core` で真、`Mode::Full` で偽です。
- `up` は `Mode::Full` の構造関数が真です。

`avail` の `fully up` は `Mode::Full` の回路の稼働率です。`degradedBelow` を書いたロールが余裕を失う確率も数えるので、`availability (exact)` より低くなります。`samples/degraded/degraded.infra` は、2 つのゾーンの 2 台のアプリ VM を `needs: 1, degradedBelow: 2` で束ねたロールと、`degradedBelow: 2` のフェイルオーバーロールを持ちます。ゾーンを 1 つ止めるシナリオ (`LoseAz2`) で、`survives` は `met  [degraded]` を返します。そのゾーンが生きているシナリオ (`LoseStandby` のアプリ層) では `met  [up]` です。

## 言語への追加

<!-- constrained-by #いま縮退をどう出しているか -->

ロールに項目 `degradedBelow: m` を加えます。稼働しているメンバーが `m` 台未満なら、ロールは `needs` を満たしていても `degraded` です。

```text
const AppTier: Role = { label: "注文 API", needs: 1, degradedBelow: 2 }
```

- `m` は `needs` 以上でなければなりません。違反は `DegradedBelowUnderNeeds` エラーです。Lean は `m = k + spare` と書くことで、この条件を型で保証しています。
- `m` がメンバー数を超えるロールは、決して `up` になりません。これは `DegradedBelowUnreachable` 警告です。
- 項目がなければ `m = needs` で、容量の縮退はありません。

`mode: "failover"` のロールも同じ項目を持てます。静的な検査では、`needs: k` のフェイルオーバーロールを `atLeast k (m - k)` として読みます。`Gate::Failover` は `k` と `spare` を持ち、回路を作るときに `spare = m - k` を置きます。`degradedBelow: 2` を付けたフェイルオーバーロールは、スタンバイを失うと `degraded` になります。冗長を失ったことが、停止する前に出力に現れます。

## Rust の変更

<!-- constrained-by #言語への追加 -->

- 回路は基底ごとに 1 つだけです。Lean の `Circuit` と同じく、`And` の辺は soft かどうかを持ち、`AtLeast` と `Failover` は `spare` を持ちます。かつての「hard だけの回路」と「soft を hard とみなす回路」の 2 本と `SoftMode` は、段 A でなくなりました。
- 読み方は評価のときに選びます。構造関数と BDD は Lean の `Mode` (`Core`、`Full`) を引数に取ります。`Core` は soft の辺を読まず、`AtLeast` に `k` 台を求めます。`Full` は soft の辺も読み、`k + spare` 台を求めます。`Mode.softHard` は Rust には要りません。
- カットセット、`absorbed`、`vacuous`、BDD の変数は、`Mode::Core` で届く事象だけを見ます。soft の辺だけで届く事象を数えると、`bounds:` の行や `not decided` の境目が変わるからです。`degradedBelow` はこの読みを動かしません。例外は `.fullyUp()` の検査で、その検査のカットセット、`absorbed`、`vacuous`、BDD の変数は `Mode::Full` で読みます。`cut_sets` は読み方を引数に取り、`cuts`、`flowCuts`、`.fullyUp()` のない `tolerates` は `Mode::Core` を渡します。
- `Circuit::level(root, down)` は、Lean の `Circuit.level` を、ゲートごとに同じ式で写します。`RoleOverride` は受け取りません。時相の探索器がレベルを読まないことを、型で守ります。
- `survives` は `level` を直接出します。`avail` の `fully up` は、`Mode::Full` の回路の確率です。Lean の `level_eq_up_iff` により、これはレベルが `up` である確率です。
- SLO 判定は `Mode::Core` の読み方のままです。縮退はサービスが動いている状態なので、SLO の停止には数えません。
- `--basis sla` で `sla` を持つロールは 1 つの事象に畳まれるので、`degradedBelow` を読めません。黙って `up` と答えず、`DegradedBelowUnderSla` の警告を出します。どの検査も読まない項目を知らせる点で `UnusedBackupClause` と同じ種類なので、警告です。`UnusedBackupClause` は基底に依らないので `check` が出します。この警告は基底に依るので、`PerfectSla` と同じく、レベルを読む `avail`、`impact`、`verify` が `--basis sla` のときに出します。サービスの回路が畳まれたロールを読まなければ出しません。`degradedBelow` が `needs` と等しいロールも、失う余裕がないので出しません。

**判定は変わりません。** `degraded` は `survives` で met です。`.fullyUp()` のない検査は、`degradedBelow` を書いても met と unmet が 1 つも入れ替わりません。変わるのは次の 3 つです。`survives` が出すレベル、`avail` の `fully up` の確率、`impact` の影響範囲の表の `degraded` の列です。影響範囲の表は、事象 1 つだけを故障させた `survives` と同じ判定なので、余裕を失わせる事象の行に、そのサービスが `degraded` として現れます。冗長を失ったことを判定で止めたい場合は、次の節の `.fullyUp()` を足します。

時相の探索器 (P3) は、レベルを読みません。フェイルオーバーの状態遷移とレベルを組み合わせるには、Lean の定義に `Failover` の状態を足す必要があるからです。

## `up` を求める表明

<!-- constrained-by #rust-の変更 -->

`degradedBelow` だけでは判定は変わりません。冗長を失ったことを検査で止めるために、チェーンメソッド `.fullyUp()` を `survives` と `tolerates` に加えます。名前は `avail` の `fully up` の行と揃えます。

```text
survives(Api, LoseAz2).fullyUp()
tolerates(Api, 1).fullyUp()
tolerates(Api, 1).over("zone").fullyUp()
```

- `survives(S, Sc).fullyUp()` は、シナリオの下で `S` のレベルが `up` なら met、`degraded` か `down` なら unmet です。出すレベルは `.fullyUp()` のない `survives` と同じです。
- `tolerates(S, n).fullyUp()` は、`n` 個以下のどの事象の故障でも `S` のレベルが `up` なら met です。Lean の `level_eq_up_iff` により、レベルが `up` であることは `Mode::Full` の構造関数が真であることと同じです。そこで、`Mode::Full` で読んだ回路の最小カットセットのうち大きさ `n` 以下のものを数えます。unmet のときは、`.fullyUp()` のない `tolerates` と同じ形で、そのカットセットを出します。
- `Mode::Full` は soft の辺も読みます。soft 依存が止まってもサービスは `degraded` なので、`.fullyUp()` の判定では soft 依存の故障も数えます。つまり `.fullyUp()` が求めるのは、冗長が残っていることと、soft 依存がすべて動いていることの両方です。たとえば `samples/checkout/checkout-fixed.infra` では、セッションキャッシュが soft 依存で Az1 にしかないため、アプリ層の冗長が残っていても次のようになります。

  ```text
  survives(Checkout, LoseCache): met  [degraded]
  survives(Checkout, LoseCache).fullyUp(): unmet  [degraded]
  tolerates(Checkout, 1).fullyUp(): unmet  counterexample {Az1}
  ```

  冗長だけを見る書き方は設けません。表示するレベルと `.fullyUp()` の判定を 1 つの定義 (レベルが `up`) に揃えるためです。`.fullyUp()` の意味だけを冗長に変えると、表示が `[degraded]` なのに met という、逆を指す出力になります。
- `.over("level")` と組み合わせられます。順番は問いません。2 回書くと `InvalidClause` です。ほかの検査に付けると、いまのチェーンメソッドと同じく `UnknownMethod` です。
- `--basis sla` で、`Mode::Full` の読みが、`sla` に畳まれて `degradedBelow` を読めないロールを通るときは、`not decided` (`DegradedBelowUnderSla`) です。黙って `up` と答えると、余裕を失う故障を見落とすからです。`sla` に畳まれた事象についての既存の `VacuousUnderSla` の規則も、`Mode::Full` の読みでそのまま使います。

## 一致の確かめ方

<!-- constrained-by #rust-の変更 -->

Rust の実装が Lean の定義と一致することは、Lean の証明の外にあります。次の 2 つで確かめます。

1. **Lean の評価器との照合。** `proofs/lean` に実行ファイル `level-oracle` があります。回路と故障集合を JSON で受け取り、各ゲートの `Circuit.level` と、`Mode.core` と `Mode.full` の `Circuit.sf` を出します。スクリプト `proofs/lean/scripts/gen-level-oracle` が、シードを固定した乱数で小さな回路を 300 個作り、この実行ファイルの答えと合わせて `proofs/lean/oracle/level.json` に書きます。`crates/infracle-core/src/circuit/level_oracle.rs` のテストはこのファイルを読み、各事例をテスト専用の `Circuit::from_gates` で Rust の `Circuit` にして、すべてのゲートの `Circuit::level` と `eval(Mode::Core)`、`eval(Mode::Full)` を Lean の答えと照らします。ファイルが空か古いと通らないように、`spare` が正の `atLeast` と `failover`、soft の辺、根のレベルの `up`、`degraded`、`down` が、それぞれ 20 以上あることも確かめます。形は [Lean の README](../proofs/lean/README.md#rust-との照合) にあります。Lean の `Circuit.eval` は共有ゲートを再評価するので、回路は 20 ゲートに抑えます。
2. **定理の写し。** `circuit.rs` のテストが、ランダムな回路で、`level >= degraded` と `Mode.core` の構造関数、`level == up` と `Mode.full` の構造関数の同値を確かめます。故障集合を 1 つ増やしてレベルが上がらないこと (単調性) も確かめます。

1 は定義の一致を、2 は Rust の 2 つの評価経路 (構造関数と BDD、レベル) の整合を確かめます。どちらかが落ちたら、Rust を直します。Lean の定義を変えるのは、意味論そのものを変えると決めたときだけです。

## 実装の状態

P4 と `.fullyUp()` は実装しました。operator の方針は「必要に応じて実装する」で、`degradedBelow` が要るのは、冗長を失った状態を停止とは別に検出したいときです。checkout のサンプルでは、1a 全断で `survives` が `degraded` を返しますが、これは soft 依存のキャッシュによるものです。アプリ層の冗長が 1 台に減ったことは、`degradedBelow` を書かなければ出力に現れません。`degradedBelow` を書いたロールは、ゾーンの全断が冗長を奪ったことを `survives` のレベルに出します。

既存のサンプルは `degradedBelow` を書いていないので、出力は 1 バイトも変わりません。新しいサンプルは `samples/degraded/degraded.infra` です。段 C で足しました。

`.fullyUp()` は段 D で足しました。`survives` と `tolerates` のチェーンメソッドで、`Mode::Full` の回路の最小カットセットを `tolerates` が数えます。`.fullyUp()` を付けた検査が `--basis sla` で畳まれた `degradedBelow` を読むときは `not decided` (`DegradedBelowUnderSla`) です。`degraded.infra` に `.fullyUp()` の検査を足し、プロトタイプ `prototype/infracle_proto.py` にも独立に実装して、照合ファイル `crates/infracle-cli/tests/oracle/degraded.estimate.txt` が確かめます。ふるまいの検査は `crates/infracle-cli/tests/fully_up.rs` です。何も故障しなくても `up` にならないモデルでは、空のカットセットが `tolerates(S, 0).fullyUp()` の反例です。この場合は設計の文面が決めていなかったので、`minimal_sets` が大きさ 0 から調べる既存の定義に従いました。`.fullyUp()` のない検査では、空のカットセットは起きません。
