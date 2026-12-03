# 論理的な破損と保持期間 (P11)

<!-- derived-from ./metrics.md#指標と現状 -->
<!-- constrained-by ./rpo.md#損失の計算 -->
<!-- constrained-by ./rto.md#データを失ったあとの復旧 -->

この文書は、誤った削除や不正な書き込みのような論理的な破損を扱う検査を定めます。破損したロールが、保持期間内のバックアップから戻せるか、戻すとどれだけのデータを失い、どれだけで戻るかを求めます。

## 問い

「誤ったマイグレーションで注文 DB が壊れ、6 時間後に気づいたとき、`Checkout` は戻せるか。失うデータは 5 分以内か。15 分以内に戻るか」に答えます。

`destroys` との違いは次のとおりです。

- `destroys` は記憶そのものを失います。失われていない複製があれば、そこから昇格できます。
- 破損は、正しく動いている複製の仕組みを通って、すべての複製に伝わります。`sync` でも `async` でも同じです。戻せるのは、破損より前の時点を写したバックアップだけです。
- バックアップは、破損に気づくまで残っていなければ使えません。そのため、バックアップの間隔だけでなく、保持期間が効きます。

## 言語への追加

| 追加 | 付く先 | 値 | 意味 |
|---|---|---|---|
| 述語 `corrupts(Scenario, Role)` | | | シナリオで、ロールのデータが論理的に壊れる |
| 節 `max_detection` | `scenario` | 時間 | 破損が起きてから気づくまでの時間の上限。0 以上 |
| 節 `retention` | `component` | 時間 | バックアップを消さずに残す時間の下限。0 以上 |

- `corrupts` のロールに `replication` がなければ `InvalidClause` です。`backs_up` と同じく、データを持たないロールには書けません。
- `corrupts` を持つシナリオに `max_detection` がなければエラー `DetectionMissing` です。
- `corrupts` のロールを `backs_up` するコンポーネントに `retention` がなければエラー `RetentionMissing` です。
- `corrupts` を持たないシナリオの `max_detection` は、どの検査も読みません。`InvalidClause` にします。
- `retention` は `UnusedBackupClause` の対象に入れます。`backs_up` しないコンポーネントの `retention` は、どの検査も読まないからです。

```text
component Snap "スナップショット (S3)" type s3 backup_interval "24h" retention "7d" max_restore "10m"
backs_up(Snap, Database)

scenario BadMigration "誤ったマイグレーション" max_detection "6h"
corrupts(BadMigration, Database)

meets_rpo(Checkout, BadMigration)
meets_rto(Checkout, BadMigration)
```

## 時刻の原点

<!-- constrained-by ./rto.md#復旧時刻の計算 -->

破損のシナリオでは、時刻 0 は破損に気づいた時刻です。破損が起きたのは、時刻 `-max_detection` から時刻 0 のあいだのどこかです。

- 気づくまで、サービスは動いているように見えます。止まるのは、気づいて書き込みを止めた時刻 0 からです。
- `meets_rto` の復旧時刻は、時刻 0 から数えます。気づくまでの時間は、復旧時間に入れません。
- `meets_rpo` の損失は、時刻 0 から過去にさかのぼって数えます。

この原点は、`destroys` と同じく「事象が時刻 0 に起き、その時刻からサービスが止まる」と読める形にするためです。気づくまでの時間を復旧時間に足す読み方もありますが、その間サービスは止まっていないので、`survives` と食い違います。

## 使えるバックアップ

<!-- constrained-by #時刻の原点 -->

破損したロール `R` のバックアップ `B` は、次の 2 つを満たすときに使えます。`meets_rpo` と `meets_rto` は、同じ判定を使います。

1. `B` のデータが、同じシナリオの `destroys` で失われていない。
2. `retention(B) >= backup_interval(B) + max_detection`。

2 の理由は次のとおりです。破損が時刻 `c` に起きると、`c` より前に取った最も新しいバックアップは、`c - backup_interval` より後に取られています。気づく時刻 `c + max_detection` には、その年齢は `backup_interval + max_detection` 以下です。保持期間がそれ以上なら、必ず残っています。

保持期間がそれより短いと、取った時刻と破損の時刻の巡り合わせ次第で、清浄なバックアップがすべて消えていることがあります。この検査は上限として保証できる値だけを使うので、そのバックアップは使えないとみなします。

- 等号で使えます。年齢がちょうど保持期間に達したバックアップは、まだ残っているとします。
- 保持期間が `backup_interval` より短いバックアップは、`max_detection` が 0 でも使えません。
- 破損の時刻ちょうどに取ったバックアップは、破損を含むとみなします。

## 損失の計算

<!-- constrained-by #使えるバックアップ -->

破損したロールの損失は、[rpo.md](./rpo.md#損失の計算) の表より先に、次の規則で決めます。

| 条件 | 損失 |
|---|---|
| 使えるバックアップがある | その `backup_interval + max_detection` のうち最小 |
| 使えるバックアップがない | 上限なし |

- 戻すと、バックアップを取った時刻から気づいた時刻までの書き込みをすべて失います。破損のあとの書き込みにも正しいものがありますが、壊れた状態の上に書かれたものなので、損失に数えます。
- スタンバイや複製は数えません。破損が伝わっているからです。
- 破損していないロールの損失は、従来の表で決めます。サービスの損失は、これまでどおりロールの損失の最大です。

## 復旧時刻の計算

<!-- constrained-by ./rto.md#データを失ったあとの復旧 -->
<!-- constrained-by #使えるバックアップ -->

破損したロールは、すべてのデータを持つメンバーが `destroys` で失われたロールと同じに扱います。違いは、使えるバックアップの判定だけです。

- 破損したロールのメンバーの `T` は、`max(T, 復元の時刻)` です。メンバー自身は故障していないので、`T` は通常 0 です。
- 復元の時刻は、使えるバックアップ `B` の `T(B) + max_restore(B)` のうち最小です。使えるバックアップがなければ戻りません。
- `max_restore` のないバックアップは、[rto.md](./rto.md#判定) と同じく上限のない事象です。

`meets_rpo` は `backup_interval` が最小のバックアップを、`meets_rto` は戻すのが最も早いバックアップを選びます。2 つは違うバックアップを選ぶことがあります。どちらの判定も、そのバックアップを選べば達成できますが、両方を同時に達成できるとは限りません。この食い違いは `destroys` にもすでにあり、この段階では直しません。

## 他の検査が読むもの

| 検査 | 破損の読み方 |
|---|---|
| `meets_rpo` | [損失の計算](#損失の計算) |
| `meets_rto` | [復旧時刻の計算](#復旧時刻の計算) |
| `survives` | 破損したロールのデータを持つメンバーが、時刻 0 に止まったとして判定する |
| `VacuousScenario` | `survives` と同じく、データを持つメンバーを止まった事象として数える |
| `impact`、`avail`、`cuts`、`tolerates` | シナリオを読まないので、変わらない |
| 時相の探索器 | シナリオを読まないので、変わらない |

## 判定と出力

判定の規則は `meets_rpo` と `meets_rto` のままです。破損の規則で決まった行は、次の形で出します。

```text
meets_rpo(Checkout, BadMigration): unmet  (loss 30h: Database rolls back to Snap, backup_interval 24h + max_detection 6h; objective 5m)
meets_rpo(Checkout, BadMigrationShort): unmet  (loss unbounded: Database corrupted and no backup outlives detection; objective 5m)
meets_rto(Checkout, BadMigration): met  (recovers at 10m by restore of Database from Snap via Database; objective 15m)
```

- `rolls back to B` は、使えるバックアップ `B` に戻した行です。
- `no backup outlives detection` は、使えるバックアップがない行です。`destroys` で失われたバックアップしかなくても、この形です。

## 例で確かめる値

`samples/rpo/checkout-restore.infra` に、`retention` と破損のシナリオを足したモデルで、期待する値を手で求めました。`Snap` は `backup_interval "24h"`、`max_restore "10m"` で、`Checkout` は `rto "15m"`、`rpo "5m"` です。`Snap` は停止しないので、`T(Snap)` は 0 です。

| 行 | 変更 | 使えるバックアップ | 損失 | `rpo` | 復旧時刻 | `rto` |
|---|---|---|---|---|---|---|
| 1 | `retention "7d"`、`max_detection "6h"` | `Snap` | 30h | unmet | 10m | met |
| 2 | `retention "30h"` (等号) | `Snap` | 30h | unmet | 10m | met |
| 3 | `retention "29h"` | なし | 上限なし | unmet | 戻らない | unmet |
| 4 | 行 1 に `destroys(Sc, Snap)` | なし | 上限なし | unmet | 戻らない | unmet |
| 5 | 行 1 に `Pitr` (`backup_interval "5m"`、`retention "7d"`、`max_restore "30m"`) | `Snap`、`Pitr` | 6h5m (`Pitr`) | unmet | 10m (`Snap`) | met |
| 6 | 行 5 で `max_detection "0s"` | `Snap`、`Pitr` | 5m (`Pitr`) | met | 10m (`Snap`) | met |
| 7 | 行 1 で `Database` を `replication async max_lag "5s"` | `Snap` | 30h | unmet | 10m | met |
| 8 | `retention "12h"`、`max_detection "0s"` | なし | 上限なし | unmet | 戻らない | unmet |

- 行 2 は等号の境界です。行 3 は 1 時間足りず、清浄なバックアップが消えている場合があります。
- 行 5 は、`meets_rpo` と `meets_rto` が違うバックアップを選ぶ例です。
- 行 7 は、`Db2` が残っていても損失が下がらないことを示します。`destroys` なら `max_lag` の 5 秒です。
- 行 8 は、保持期間が間隔より短い例です。
- どの行でも `survives(Checkout, Sc)` は unmet です。`Database` のメンバーが時刻 0 に止まるからです。

## 検証

- 上の表の 8 行を、サンプルと `crates/infracle-cli/tests/` の照合テストで再現します。
- ランダムなモデルで、次の性質を確かめます。
  - `retention` を長くしても、損失は増えず、復旧時刻は遅くならない。
  - `max_detection` を長くしても、損失は減らない。
  - 破損したロールの損失は、`replication` の方式によらない。
- `prototype/rto_proto.py` と `crates/infracle-core/tests/cross_check.rs` の模擬に、破損を足します。模擬は閉形式を呼ばず、使えるバックアップを、破損の時刻と取った時刻を列挙して直接求めます。

## 範囲に入れないもの

- **遅延させた複製。** 一定時間遅れて適用するスタンバイは、破損から守る手段になりますが、v1 では扱いません。
- **破損のロール間の伝播。** 壊れたデータを読んだ別のロールが、さらに壊れることは扱いません。シナリオに `corrupts` を並べて書きます。
- **破損の時刻を選べる復元。** トランザクションログによる任意の時点への復元は、`backup_interval` を小さく書いて近似します。
- **RTO と RPO を同時に満たすバックアップの選択。** [復旧時刻の計算](#復旧時刻の計算)に書いたとおりです。
