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

- シナリオの `fails: [X]` は、これまでどおり `X` が止まることを表します。データは残ります。
- 新しい項目 `destroys: [X]` は、`X` が止まり、`X` に置かれたデータが失われることを表します。`fails: [X]` も含みます。
- `X` がドメインなら、そのドメインに (`in` をたどって) 置かれたすべてのコンポーネントのデータが失われます。

## 言語への追加

| 追加 | 付く先 | 値 | 意味 |
|---|---|---|---|
| 項目 `replication` | `Role` | `"sync"`、`"async"`、`"none"` | このロールはデータを持つ。メンバー間の複製の方式 |
| 項目 `maxLag` | `Role` | 時間 | `async` の複製の遅れの上限 |
| 項目 `backupInterval` | `Component` | 時間 | バックアップを取る間隔の上限 |
| 項目 `backsUp` | `Component` | ロールの並び | コンポーネントがロールのバックアップを保存する |
| 項目 `destroys` | `Scenario` | ドメインかコンポーネントの並び | シナリオでデータが失われる |
| 項目 `rpo` | `Service` | 時間 | データ損失の目標 |
| アサーション `meetsRpo(Service, Scenario)` | | | シナリオでの損失が `rpo` 以内 |

- `replication` は、`mode: "failover"` のロールか、メンバーが 1 つのロールか、`replicas` のロールにだけ書けます。メンバーが 1 つなら `none` だけ、`replicas` のロールなら `sync` だけが書けます。クォーラムで書き込むリングの損失は [replicas.md](./replicas.md#データの損失) です。`replicas` のない k-of-n のロールには書けません。何個の複製に載るかが分からないからです。
- `replication: "async"` なのに `maxLag` がなければエラー `MaxLagMissing` です。
- `replication: "async"` でないロールの `maxLag` は、エラー `InvalidClause` です。`replication` のないロールも含みます。読まれない上限を、検査済みの設定に見せないためです。
- `backsUp` のロールに `replication` がなければ、エラー `InvalidClause` です。メッセージは `` `backsUp` needs role `R` to have a `replication` field `` です。引数の型は合っているので `WrongKind` ではなく、「項目が足りない」を表す `meetsRpo` の `rpo` のない場合と同じ `InvalidClause` にしました。
- `backsUp` のコンポーネントに `backupInterval` がなければエラー `BackupIntervalMissing` です。
- `meetsRpo` のサービスに `rpo` がなければ `InvalidClause` です。

```text
const Database: Role = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s,
  replication: "sync" }
const Snap: S3Standard = { label: "スナップショット (S3)", backupInterval: 24h, in: Tokyo, backsUp: Database }

const LoseTokyo: Scenario = { label: "東京リージョンの喪失", destroys: [Tokyo] }

const Checkout: Service = { label: "注文確定", slo: 99.9, rto: 15m, rpo: 5m }
meetsRpo(Checkout, LoseTokyo)
```

## 損失の計算

<!-- constrained-by #止まることと失われること -->

サービスの損失は、サービスが hard 依存でたどれる、`replication` を持つロールの損失のうち最大です。soft 依存のロールは数えません。縮退で済むロールのデータは、サービスの約束の外とみなします。

ロール `R` の損失は、シナリオの事象が時刻 0 に起きたとして、次の順に決めます。シナリオが `R` を `corrupts` するときは、この表より先に、[corruption.md](./corruption.md#損失の計算) の規則で決めます。

| 条件 | 損失 |
|---|---|
| プライマリが止まっていない | 0 |
| プライマリが止まった。失われていないスタンバイがある | `sync` なら 0、`async` なら `maxLag` |
| プライマリが止まった。データが残るメンバーはプライマリだけ | 0 (プライマリの修理を待つ) |
| すべてのメンバーのデータが失われた。失われていない `backsUp` のコンポーネントがある | その `backupInterval` のうち最小 |
| すべてのメンバーとバックアップのデータが失われた | 上限なし |

- プライマリが止まると、自動のフェイルオーバーが起きるとみなします。プライマリが `switchover` より早く戻る場合もありますが、その場合を数えないので、損失は多めに出ます。安全側の誤差です。
- 2 行目のスタンバイは、時刻 0 に止まっていても、データが残っていれば数えます。修理のあとに昇格できるからです。
- `none` のロールでスタンバイはありません。メンバーのデータが失われればバックアップに頼ります。
- 損失は、宣言された上限 (`maxLag`、`backupInterval`) だけから決まります。そのため、データを持つロールがあれば `not decided` は起きません。`NoDataRole` だけが例外です。
- バックアップから戻す時間は、損失ではなく復旧時間です。`maxRestore` として [rto.md](./rto.md#データを失ったあとの復旧) の `meetsRto` が読みます。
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
meetsRpo(Checkout, LoseAz1): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
meetsRpo(Checkout, LoseTokyo): unmet  (loss unbounded: Database lost Db1, Db2 and its backups Snap)
```

## 例で確かめる値

上の例のモデル (checkout-fixed に `Snap` を足したもの) で、期待する値を手で求めました。実装はこの表を照合テストにします。

| シナリオ | `Database` の状態 | 損失 | `rpo: 5m` |
|---|---|---|---|
| `fails: [Az1]` | プライマリ停止、`Db2` が残る、`sync` | 0 | met |
| 同上、`replication: "async", maxLag: 5s` | 同上 | 5 秒 | met |
| `destroys: [Db1]` | プライマリ喪失、`Db2` が残る | 0 | met |
| `destroys: [Az1, Az2]` | 両メンバー喪失、`Snap` (東京) が残る | 24 時間 | unmet |
| `destroys: [Tokyo]` | 両メンバーと `Snap` を喪失 | 上限なし | unmet |
| 同上、`Snap` を大阪のドメインに置く | 両メンバー喪失、`Snap` が残る | 24 時間 | unmet |

実装は `samples/rpo/` の 3 つのサンプルでこの表の 6 行を再現し、手で求めた値と一致しました。結果は [metrics.md](./metrics.md#p10-rpo) に記録します。

## 範囲に入れないもの

- **耐久性の確率。** 年あたりのデータ喪失確率は、`destroys` の確率が要ります。ベンダーの耐久性の数値 (S3 の 99.999999999% など) を入れる方法は、P8 と合わせて考えます。
- **k-of-n の複製。** `replicas` のない k-of-n のロールは、データを持てません。クォーラムで書き込むストアは `replicas` で書きます ([replicas.md](./replicas.md#データの損失))。
- **論理的な破損。** 誤った削除や不正な書き込みは、複製にもそのまま伝わります。`corrupts` と `retention` で扱います。設計は [corruption.md](./corruption.md) です。
