# 複製のリング

<!-- derived-from ../prototype/distributed/README.md -->
<!-- constrained-by ./degraded.md#言語への追加 -->
<!-- constrained-by ./formal.md -->

この文書は、データを R 個の複製に分けて持ち、Q 個に届けば読み書きできるロール (Loki と Cortex の ingester、store-gateway、Cassandra のようなリング) の書き方と意味を定めます。

## 何が困っていたか

Loki と Cortex の実験 ([prototype/distributed/README.md](../prototype/distributed/README.md)) では、複製のリングを素直に書くと、判定が実際より強く出ました。

```text
// 6 台の ingester。複製数 3、ゾーンを意識、書き込みのクォーラム 2
const Ring: Role = { label: "ingesters", needs: 2 }
```

`needs: 2` は「6 台のうち 2 台」です。実際には、1 つのストリームは 3 つのゾーンの 1 台ずつに複製を持ち、そのうち 2 台に書ければ成功です。別々のゾーンの 2 台を失うと、その 2 台に複製を持つストリームが書けません。素直な書き方は、これを `met` と出します。警告も出ません。

正しく出すには、ゾーンごとのロール、ゾーンの複製を表す論理の部品、それらを束ねるロールの 3 段が要りました。部品は実在せず、カットセットと図を汚します。

## 言語への追加

ロールに 2 つの項目を加えます。

| 項目 | 値 | 意味 |
|---|---|---|
| `replicas` | 1 以上の整数 R | 1 つのデータ (ストリーム、系列、ブロック) を R 個のメンバーに複製する |
| `spreadOver` | ドメインの階層名 (`"zone"`) | R 個の複製を、この階層の別々のドメインに置く (ゾーンを意識した複製) |

`replicas` を書いたロールでは、`needs` と `degradedBelow` は、メンバーの数ではなく、1 つのデータの R 個の複製のうちの数を数えます。

```text
const Ring: Role = { label: "ingester ring", replicas: 3, needs: 2, spreadOver: "zone" }
const Gateways: Role = { label: "store-gateway ring", replicas: 3, needs: 1, spreadOver: "zone" }
```

- `needs: Q` は、どのデータも Q 個の複製が稼働していなければならないことです。
- `degradedBelow: D` は、どのデータも D 個の複製が稼働していなければ `degraded` であることです。Q 以上 R 以下です。

## 稼働の条件

<!-- constrained-by #言語への追加 -->

データは多く、メンバーのどの組み合わせにも、どれかのデータの複製が載っていると仮定します。データの数が少ない、または置き方を選べるリングでは、この仮定は判定を弱めます (悲観的になります)。

ロールが数える単位を次のように決めます。

- `spreadOver` があれば、メンバーをその階層のドメインごとにまとめたものが単位です。単位が稼働するのは、そのすべてのメンバーが稼働しているときです。ゾーンの 1 台が止まれば、そのゾーンに複製を持つデータの一部が欠けるからです。
- `spreadOver` がなければ、メンバー 1 台が 1 単位です。

単位が `u` 個のとき、止まった単位が `R - Q` 個以下ならロールは稼働です。`R - Q + 1` 個の単位が止まると、その全部に複製を持つデータが Q 個に届きません。回路では、ロールは単位の `AtLeast { k: u - (R - Q), spare: D - Q }` です。単位は、メンバーの `And` か、メンバーそのものです。新しいゲートは要らず、Lean の定理 ([formal.md](./formal.md)) はそのまま成り立ちます。

`replicas` のないロールは、メンバー 1 台が 1 単位で、`k = needs` です。今までと同じです。

復旧の時刻 (`meetsRto`) も同じ単位で数えます。単位が稼働に戻る時刻はメンバーの最も遅い時刻で、ロールは k 番目に早く戻る単位の時刻に戻ります。

## 検査

| 形 | 診断 |
|---|---|
| `needs` が `replicas` を超える | `RoleUnderfilled` |
| 単位の数が `replicas` に満たない | `RoleUnderfilled` |
| `degradedBelow` が `replicas` を超える | `DegradedBelowUnreachable` |
| メンバーの配置から、`spreadOver` の階層のドメインを 1 つに決められない (`scope: "global"`、別々のゾーンへの配置) | `SpreadUnplaced` |
| `spreadOver` の階層のドメインがモデルに 1 つもない (階層名の打ち間違い)。メンバーごとではなく、ロールに 1 つ | `SpreadUnplaced` |
| `replicas` のない `spreadOver` | `InvalidClause` |
| `mode: "failover"` と `replicas` | `InvalidClause` |
| `replicas` と、`"sync"` でない `replication` | `InvalidClause` |

## データの損失

<!-- constrained-by #稼働の条件 -->
<!-- constrained-by ./rpo.md#損失の計算 -->

`replication: "sync"` を書いたリングは、データを持ちます。意味は「確認を返した書き込みは、少なくとも `needs` 個の複製に載っている」です。Loki と Cortex の書き込みは、R 個のうち Q 個に届けば成功を返すので、確認された書き込みが載っているのは Q 個だけのことがあります。フェイルオーバーのロールの `sync` (すべてのスタンバイに載る) より弱い約束です。`async` と `none` は書けません。

```text
const Ring: Role = { label: "ingester ring", replicas: 3, needs: 2, spreadOver: "zone", replication: "sync" }
const Bucket: S3Standard = { label: "chunks", in: Tokyo, backupInterval: 2h, backsUp: Ring }
```

シナリオの `destroys` が、単位のメンバーのデータを 1 つでも失わせたとき、その単位はデータを失ったと数えます。データは多く、どの単位の組にも、確認された複製がちょうどそこにある書き込みがあると仮定します ([稼働の条件](#稼働の条件)と同じ仮定です)。

| 条件 | 損失 |
|---|---|
| データを失った単位が `needs` 個未満 | 0。どの書き込みにも複製が残る |
| データを失った単位が `needs` 個以上。失われていない `backsUp` のコンポーネントがある | その `backupInterval` のうち最小 |
| データを失った単位が `needs` 個以上。バックアップもない | 上限なし |

- `backsUp` は、Loki の S3 への書き出し (チャンクの書き出し、`max_chunk_age`) のような、リングの外にデータを移す仕組みに書きます。`backupInterval` は、まだ書き出していないデータの古さの上限です。
- 破損 (`corrupts`) は、ほかのロールと同じく [corruption.md](./corruption.md#損失の計算) の規則で決めます。

**復旧の時刻。** データを失ったリングは、バックアップからの復元を待ちません。書き出し済みのデータはバックアップの場所から読まれ、リングはメンバーが戻れば、失った書き込みなしで動きます。`meetsRto` は、メンバーの修理だけを数えます。破損したリングは、ほかのロールと同じく止まって復元を待ちます。

**リングが数えるのは、書き出し前の書き込みだけです。** 書き出し済みのデータは、バックアップの側のデータです。バックアップを失うと、リングの損失は 0 のままで、書き出し済みのデータの損失はどこにも出ません。それを見るには、バックアップのコンポーネントにデータのロール (`needs: 1, replication: "none"`) を果たさせ、そのデータを読むサービスに `rpo` を書きます (`samples/replicas/ring-rpo.infra` の `Chunks` と `History`)。

**確かめたこと。** Loki と Cortex の実験の期待を、`prototype/distributed/*/probe-rpo-replicas.infra` で再現しました。`expected.md` のデータ損失の表の 8 行 (Loki 4、Cortex 4) は、1 ゾーンの喪失が 0、2 ゾーンの喪失が書き出しの間隔、リージョンが上限なし、ディスクを残す停止が 0 です。Loki ではさらに 2 つを試しました。別ゾーンの 2 台のディスクの喪失は書き出しの間隔で、`expected.md` の引用 (「2 台は失えない」) から導いた期待です。同じゾーンの 2 台は 0 で、検査のあとに足した期待です。`samples/replicas/ring-rpo.infra` が判定を固定します。`crates/infracle-core/tests/rpo.rs` は、乱数のリングの損失を、複製の置き方と確認の組をすべて数え上げた値と照らします。

## 残る限界

- 素直な `needs: 2` の書き方は、今も警告なしに強い判定を出します。直ったのは、正しく書ける形ができたことです。
- バックアップを失っても、リングの損失は 0 です。書き出し済みのデータは、バックアップのロールとして別に書きます ([データの損失](#データの損失))。
- 書き込みの確認がクォーラムより少ない複製で返る構成 (Cassandra で書き込み `ONE`、読み出し `QUORUM`) は、`needs` を読み出しのクォーラムに書くと、損失が実際より小さく出ます。データの損失を見るなら、`needs` を書き込みの確認の数にします。
- 配置の図はロールに `2 of 3 replicas, one per zone` と書きます。アーキテクチャの図はロールをメンバーへの線に展開するので、「R のうち Q」を描きません。
