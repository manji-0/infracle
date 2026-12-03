# RPO の検査 (P10)

<!-- derived-from ./metrics.md#p10-rpo -->
<!-- constrained-by ./rto.md#言語への追加 -->

この文書は、指定した障害でどれだけの時間分のデータを失うかを計算し、目標の RPO と比べる検査を定めます。

## 問い

「`LoseTokyo` が起きたとき、`Checkout` が失うデータは 5 分以内か」に答えます。答えは、次の 2 つで決まります。

- どの複製が次の書き込み先になるか
- その複製が、失われた書き込み先からどれだけ遅れていたか

## 止まることと失われること

これまでのモデルの故障は「止まる」だけでした。ゾーン障害のあとに修理されると、そのゾーンのディスクも戻ります。データを失うには、記憶そのものが壊れる事象が要ります。

- `fails(Sc, X)` は、これまでどおり `X` が止まることを表します。データは残ります。
- 新しい述語 `destroys(Sc, X)` は、`X` が止まり、`X` に置かれたデータが失われることを表します。`fails(Sc, X)` も含みます。
- `X` がドメインなら、そのドメインに (`within` をたどって) 置かれたすべてのコンポーネントのデータが失われます。

## 言語への追加

| 追加 | 付く先 | 値 | 意味 |
|---|---|---|---|
| 節 `replication` | `role` | `sync`、`async`、`none` | このロールはデータを持つ。メンバー間の複製の方式 |
| 節 `max_lag` | `role` | 時間 | `async` の複製の遅れの上限 |
| 節 `backup_interval` | `component` | 時間 | バックアップを取る間隔の上限 |
| 述語 `backs_up(Component, Role)` | | | コンポーネントがロールのバックアップを保存する |
| 述語 `destroys(Scenario, Domain \| Component)` | | | シナリオでデータが失われる |
| 節 `rpo` | `service` | 時間 | データ損失の目標 |
| アサーション `meets_rpo(Service, Scenario)` | | | シナリオでの損失が `rpo` 以内 |

- `replication` は、`mode failover` のロールか、メンバーが 1 つのロールにだけ書けます。メンバーが 1 つなら `none` だけが書けます。k-of-n のロールの複製 (クォーラムの書き込み) は v1 に入れません。
- `replication async` なのに `max_lag` がなければエラー `MaxLagMissing` です。
- `replication async` でないロールの `max_lag` は、エラー `InvalidClause` です。`replication` のないロールも含みます。読まれない上限を、検査済みの設定に見せないためです。
- `backs_up` のロールに `replication` がなければ、エラー `InvalidClause` です。メッセージは `` `backs_up` needs role `R` to have a `replication` clause `` です。引数の kind は合っているので `WrongKind` ではなく、「節が足りない」を表す `meets_rpo` の `rpo` のない場合と同じ `InvalidClause` にしました。
- `backs_up` のコンポーネントに `backup_interval` がなければエラー `BackupIntervalMissing` です。
- `meets_rpo` のサービスに `rpo` がなければ `InvalidClause` です。

```text
role Database "注文 DB" needs 1 mode failover switchover "60s" replication sync
component Snap "スナップショット (S3)" from aws.S3Standard backup_interval "24h"
placed(Snap, Tokyo)
backs_up(Snap, Database)

scenario LoseTokyo "東京リージョンの喪失"
destroys(LoseTokyo, Tokyo)

service Checkout "注文確定" slo 99.9 rto "15m" rpo "5m"
meets_rpo(Checkout, LoseTokyo)
```

## 損失の計算

<!-- constrained-by #止まることと失われること -->

サービスの損失は、サービスが hard 依存でたどれる、`replication` を持つロールの損失のうち最大です。soft 依存のロールは数えません。縮退で済むロールのデータは、サービスの約束の外とみなします。

ロール `R` の損失は、シナリオの事象が時刻 0 に起きたとして、次の順に決めます。シナリオが `R` を `corrupts` するときは、この表より先に、[corruption.md](./corruption.md#損失の計算) の規則で決めます。

| 条件 | 損失 |
|---|---|
| プライマリが止まっていない | 0 |
| プライマリが止まった。失われていないスタンバイがある | `sync` なら 0、`async` なら `max_lag` |
| プライマリが止まった。データが残るメンバーはプライマリだけ | 0 (プライマリの修理を待つ) |
| すべてのメンバーのデータが失われた。失われていない `backs_up` のコンポーネントがある | その `backup_interval` のうち最小 |
| すべてのメンバーとバックアップのデータが失われた | 上限なし |

- プライマリが止まると、自動のフェイルオーバーが起きるとみなします。プライマリが `switchover` より早く戻る場合もありますが、その場合を数えないので、損失は多めに出ます。安全側の誤差です。
- 2 行目のスタンバイは、時刻 0 に止まっていても、データが残っていれば数えます。修理のあとに昇格できるからです。
- `none` のロールでスタンバイはありません。メンバーのデータが失われればバックアップに頼ります。
- 損失は、宣言された上限 (`max_lag`、`backup_interval`) だけから決まります。そのため、データを持つロールがあれば `not decided` は起きません。`NoDataRole` だけが例外です。
- バックアップから戻す時間は、損失ではなく復旧時間です。`max_restore` として [rto.md](./rto.md#データを失ったあとの復旧) の `meets_rto` が読みます。
- `async` のロールでスタンバイが失われると、損失は 0 に下がります。昇格先がなく、プライマリが修理を待つからです (3 行目)。書き込みは失わず、止まる時間が延びます。`sync` と `none` では、失われる事象を増やしても損失は下がりません。

## 判定

| 条件 | 判定 |
|---|---|
| サービスが hard 依存でたどれる、`replication` を持つロールがない | `not decided`。理由は `NoDataRole` |
| 損失が `rpo` 以下 | met |
| 損失が `rpo` を超える、または上限なし | unmet |

データを持つロールがなければ、検査したデータがありません。損失 0 の met は、何も検査していないものを検査済みに見せるので出しません。`replication` を持つロールがあっても、`soft` 依存でしかたどれなければ、サービスの約束の外なので同じです。

出力は、損失を決めたロールと理由を 1 行で示します。

```text
meets_rpo(Checkout, LoseAz1): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
meets_rpo(Checkout, LoseTokyo): unmet  (loss unbounded: Database lost Db1, Db2 and its backups Snap)
```

## 例で確かめる値

上の例のモデル (checkout-fixed に `Snap` を足したもの) で、期待する値を手で求めました。実装はこの表を照合テストにします。

| シナリオ | `Database` の状態 | 損失 | `rpo "5m"` |
|---|---|---|---|
| `fails(Sc, Az1)` | プライマリ停止、`Db2` が残る、`sync` | 0 | met |
| 同上、`replication async max_lag "5s"` | 同上 | 5 秒 | met |
| `destroys(Sc, Db1)` | プライマリ喪失、`Db2` が残る | 0 | met |
| `destroys(Sc, Az1)` と `destroys(Sc, Az2)` | 両メンバー喪失、`Snap` (東京) が残る | 24 時間 | unmet |
| `destroys(Sc, Tokyo)` | 両メンバーと `Snap` を喪失 | 上限なし | unmet |
| 同上、`Snap` を大阪のドメインに置く | 両メンバー喪失、`Snap` が残る | 24 時間 | unmet |

実装は `samples/rpo/` の 3 つのサンプルでこの表の 6 行を再現し、手で求めた値と一致しました。結果は [metrics.md](./metrics.md#p10-rpo) に記録します。

## 範囲に入れないもの

- **耐久性の確率。** 年あたりのデータ喪失確率は、`destroys` の確率が要ります。ベンダーの耐久性の数値 (S3 の 99.999999999% など) を入れる方法は、P8 と合わせて考えます。
- **k-of-n の複製。** クォーラムで書き込むストアは v1 に入れません。
- **論理的な破損。** 誤った削除や不正な書き込みは、複製にもそのまま伝わります。`corrupts` と `retention` で扱います。設計は [corruption.md](./corruption.md) です。
