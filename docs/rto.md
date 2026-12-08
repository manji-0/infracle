# RTO の検査 (P9)

<!-- derived-from ./metrics.md#p9-rto -->
<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->

この文書は、指定した障害からサービスが戻るまでの時間を計算し、目標の RTO と比べる検査を定めます。

## 問い

「`LoseAz1` が起きたとき、`Checkout` は 15 分以内に戻るか」に答えます。戻り方は 2 つあります。

- フェイルオーバーで戻る。時間は切り替えの時間で決まります。
- 修理で戻る。時間は修理の時間で決まります。

どちらでも、判定が保証として読めるように、上限として宣言された時間だけで met を出します。

## 言語への追加

### 名前の整理: ロールの `rto` を `switchover` にする

RTO は業界ではサービスに課す目標を指します。いまロールが持つ `rto` は、切り替えにかかる時間という入力です。入力と目標を同じ名前にしないため、ロールの項目を `switchover` に改めます。`sla` (入力) と `slo` (目標) を分けたのと同じ理由です。

- `switchover` は、プライマリの停止を検知してからスタンバイが書き込みを受けるまでの時間の上限です。
- `avail` のフェイルオーバー項も `switchover` を読みます。上限を 1 回の停止時間として使うので、稼働率は低めに出ます。安全側の誤差です。
- 診断 `RtoMissing` は `SwitchoverMissing` になります。
- 古い名前を残す移行期間は設けません。言語はまだ公開していないので、サンプル、テスト、文書をまとめて直します。

### 新しい項目

| 項目 | 付く型 | 値 | 意味 |
|---|---|---|---|
| `rto` | `Service` | 時間 | 復旧時間の目標 |
| `maxRepair` | `Domain`、`Component` | 時間 | 故障してから稼働に戻るまでの時間の上限 |
| `maxRestore` | `Component` | 時間 | バックアップとして使うコンポーネントから、ロールのデータを戻す時間の上限 |

`maxRepair` は `mttr` と別の項目です。`mttr` は平均で、稼働率の計算に使います。`maxRepair` は上限で、RTO の判定に使います。平均を上限の代わりにはしません。クラウドのゾーンやマネージドサービスの障害のように、自分で修理時間を約束できない事象には `maxRepair` を書かないでください。

`maxRestore` は、`backsUp` の項目を持つコンポーネントに書きます。バックアップが稼働している状態から、データを戻し終えるまでの時間の上限です。`maxRepair` と同じく、約束できる時間だけを書きます。

### 新しいアサーション

```text
const Checkout: Service = { label: "注文確定", slo: 99.9, rto: 15m }
meetsRto(Checkout, LoseAz1)
```

`meetsRto(Service, Scenario)` は、シナリオの事象が時刻 0 に同時に壊れたあと、サービスが `rto` 以内に戻ることを主張します。サービスに `rto` がなければ `InvalidClause` です。

## 復旧時刻の計算

<!-- constrained-by ./language-reference.md#稼働の条件 -->

各ノードについて、稼働に戻る最も早い時刻 `T` を、依存をたどって求めます。故障していない事象の `T` は 0、故障した事象の `T` は `maxRepair` です。

| ノード | `T` |
|---|---|
| `Domain` | 自身、`in` の親のうち最大 |
| `Component` | 自身、`in` のドメイン、hard 依存のロールのうち最大 |
| `Role` (k-of-n) | メンバーの `T` の k 番目に小さい値と、hard 依存のロールの `T` のうち最大。`replicas` のロールは単位 ([replicas.md](./replicas.md#稼働の条件)) の `T` (単位のメンバーの `T` の最大) の k 番目で、k は単位の数から `replicas - needs` を引いた数 |
| `Role` (`mode: "failover"`) | `min(T(primary), min(T(standby) + switchover))` と、hard 依存のロールの `T` のうち最大 |
| `Service` | hard 依存のロールの `T` のうち最大 |

- スタンバイは、自身が稼働に戻ってから `switchover` の後に書き込みを受けます。
- 復旧時刻はサービスの `T` です。soft 依存は数えません。縮退して動いていれば、戻ったとみなします。
- 構造は、性質の検査と同じく `estimate` 基底のものを読みます。`--basis` に関係しません。

### データを失ったあとの復旧

<!-- constrained-by ./rpo.md#止まることと失われること -->

`destroys` でデータが失われると、修理だけではロールは戻りません。修理されたメンバーには、データがないからです。`replication` を持つロールについて、次の順に決めます。ロール `R` のデータを持つメンバーは、[rpo.md](./rpo.md#損失の計算) と同じです。`replication: "none"` ではプライマリだけ、それ以外ではすべてのメンバーです。

| 条件 | メンバーの `T` |
|---|---|
| データを持つメンバーに、失われていないものがある | 上の表のとおり。失われたメンバーは、データについては無関係 |
| すべてのデータを持つメンバーが失われた | 上の表の `T` と、`R` の復元の時刻のうち大きい方。`R` のすべてのメンバーに同じ時刻がかかる |

- データが残るメンバーがあるなら、サービスは止まらずに済みます。昇格できるか、その修理を待てるからです。失われたメンバーに複製を作り直す時間は、サービスの復旧に数えません。
- `R` の復元の時刻は、失われていない `backsUp` のコンポーネント `B` ごとに `T(B) + maxRestore(B)` を求め、最小のものです。`B` が稼働してからでないと戻せないので、足します。
- 失われていないバックアップがなければ、復元の時刻は戻らない (`never`) です。
- バックアップに `maxRestore` がなければ、その復元は上限のない事象です。次の[判定](#判定)で、`maxRepair` のない事象と同じに数え、`T_bound` では戻らない、`T_free` では時刻 0 とします。
- `B` が `R` の復元を待つ依存 (`B` が `R` に hard 依存するなど) があると、復元は自分を待ちます。この場合は戻らない (`never`) とみなします。
- 出力の連鎖も、この扱いのまま復元の先をたどります。`B` から先では、`R` の復元を待つメンバーを戻らないとみなした `T` を使います。そのため、同じロールが連鎖に 2 度現れることがあります。たとえば、`R` のメンバー `M` が別のロール `Q` のメンバーでもあり、`B` が `Q` に hard 依存すると、連鎖は `Q -> M -> B -> Q` となります。2 度目の `Q` は、復元を待つ `M` を数えない `Q` です。
- 同じ時刻に戻る候補が複数あれば、連鎖の短いほうを選び、それも同じなら先に書いたほうを選びます。k-of-n のロールのメンバー、ノードの入力、フェイルオーバーの待機系のどれでも同じ規則です。上の例でも、`Q` の別のメンバーが `M` と同じ時刻に戻るなら、連鎖は `Q -> (そのメンバー)` で終わります。
- コンポーネントが、データを失った複数のロールのメンバーなら、それらの復元の時刻のうち最大を使います。
- シナリオが `corrupts` するロールは、すべてのデータを持つメンバーが失われたロールと同じに扱います。使うバックアップは、[corruption.md](./corruption.md#使えるバックアップ) の規則で使えるものに限ります。

### 時刻についての単調性

この式は、各ノードが一度稼働に戻ったら再び止まらないことを前提にしています。修理済みの事象は増える一方で、切り替えも取り消されないので、成り立つはずです。Lean の証明は `Failover` を扱っていないので、総当たりの試作で確かめました。

`prototype/rto_proto.py` は、上の式と、時刻を 1 秒ずつ進めて各時刻の状態を直接評価する模擬を比べます。模擬では、フェイルオーバーのロールは「時刻 `t` にプライマリが稼働しているか、時刻 `t - switchover` にスタンバイが稼働している」ときに稼働します。サンプルの全事象について、1 個と 2 個の故障の組と各シナリオで比べました。

| モデル | 比べた組 | 結果 |
|---|---|---|
| `samples/checkout/checkout-fixed.infra` (全事象に `mttr` を補ったもの) | 93 | すべて一致し、すべて単調 |
| `samples/checkout/checkout.infra` (同上) | 80 | すべて一致し、すべて単調 |

`LoseAz1` の復旧時刻は、checkout-fixed で 60 秒 (Database の切り替え)、checkout で 4 時間 (Az1 の修理を待つ) でした。

この表の確認は、`mttr` を修理時間にした最初の試作の結果です。実装後の試作は `maxRepair` を修理時間とし、`T_bound` と `T_free` の両方を模擬と比べます。結果は[実装の結果](#実装の結果)に書きます。

## 判定

上限のない事象があっても、判定できる場合があります。復旧時刻は修理時間について単調なので、次の 2 つを計算します。

- `T_bound`: `maxRepair` のない事象は戻らないとみなした復旧時刻
- `T_free`: `maxRepair` のない事象は時刻 0 に戻るとみなした復旧時刻

| 条件 | 判定 |
|---|---|
| `T_bound <= rto` | met。上限のない事象の修理を待たずに戻る |
| `T_free > rto` | unmet。上限のある事象が上限いっぱいかかると、上限のない事象がすぐ直っても間に合わない。目標を保証できないという意味で、上限のある事象が早く直れば間に合うこともある |
| それ以外 | `not decided`。理由は `RepairUnbounded` で、修理を待つ事象を名前で示す |

`maxRestore` のないバックアップは、上限のない事象として同じ表に入ります。`RepairUnbounded` は、そのバックアップのコンポーネント名を、故障事象と並べて名前順に出します。故障事象とバックアップが同じコンポーネントのときは、1 つの事象として、修理と復元の両方が上限のないものとみなします。

`switchover` のないフェイルオーバーロールは、すでに `SwitchoverMissing` エラーなので、ここでは起きません。

復元で戻る場合の出力は、`by restore of ロール from バックアップ` です。

```text
meetsRto(Checkout, LoseDbs): met  (recovers at 10m by restore of Database from Snap via Database; objective 15m)
meetsRto(Checkout, LoseDbs): not decided (RepairUnbounded: Snap)
```

出力は次の形です。

```text
meetsRto(Checkout, LoseAz1): met  (recovers at 60s by switchover of Database; objective 15m)
meetsRto(Checkout, LoseNat): not decided (RepairUnbounded: NatA; mean recovery 30m from mttr)
```

- met と unmet では、復旧時刻を決めたノードの連鎖を 1 行で示します。
- `not decided` では、参考として `mttr` から求めた平均の復旧時刻を添えます。判定には使いません。`mttr` もなければ添えません。

## 検証

- `prototype/rto_proto.py` の総当たりを、Rust の実装の照合に使います。サンプルと、ランダムなモデルの両方で比べます。
- 名前の整理の前後で、`avail`、`cuts`、`verify` の数値がサンプルで変わらないことを確かめます。
- 判定の 3 つの場合 (met、unmet、`not decided`) を、それぞれ 1 つ以上のサンプルで示します。
- 復元の規則は、`prototype/rto_proto.py` と `crates/infracle-core/tests/cross_check.rs` の模擬が、それぞれ別に書いた式で確かめます。模擬は、メンバーが時刻 `t` に稼働するのを、「失われていないバックアップが `t - maxRestore` に稼働していた」ときとします。ランダムなモデルは、複製を持つロール、バックアップ、失われたデータを含みます。`samples/rpo/checkout-restore.infra` が、met、unmet、データが残るメンバーのある場合を示します。

## 実装の結果

<!-- derived-from #検証 -->

名前の整理は、数値、判定、状態数、反例を変えませんでした。`scripts/gen-oracle.sh` で作り直した `avail` と `verify` の照合ファイルは、見出しの 3 つの名前 (`switchover term`、`avail. with switchover`、`switchover share`) を戻すと、変更前と同じです。

試作 `prototype/rto_proto.py` は、時刻を 1 秒ずつ進める代わりに、状態が変わりうる時刻 (`maxRepair` と、切り替えの任意の和) だけを順に見ます。閉形式を呼ばないので、模擬は独立のままです。

| モデル | 比べた組 | 結果 |
|---|---|---|
| `samples/checkout/checkout.infra` | 81 | すべて一致し、すべて単調 |
| `samples/checkout/checkout-fixed.infra` | 93 | すべて一致し、すべて単調 |

組は、1 個と 2 個の故障と各シナリオで、`T_bound` と `T_free` の両方を数えています。Rust の実装は、同じ値を `crates/infracle-cli/tests/oracle.rs` で、ランダムなモデルを `crates/infracle-core/tests/cross_check.rs` で比べています。

この文書の出力例と実装は、1 点だけ違います。

- 出力例の `recovers at 60s` は、実装では `recovers within 60s` です。checkout-fixed の `LoseAz1` では、`Az1` に `maxRepair` がなく、`T_bound` の 60 秒は最悪の側の値だからです。正確な時刻は `Az1` がすぐ戻れば 0 秒まで早まります。`maxRepair` のない事象が結果に効かないときだけ `recovers at` と書きます。
