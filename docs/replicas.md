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
| `replication` と `replicas` | `InvalidClause` (メンバーが複数のロールへの `replication` を拒む既存の検査) |

`replication` を拒むのは、k-of-n の複製のデータ損失を v1 に入れない決め ([rpo.md](./rpo.md)) がそのままだからです。

## 残る限界

- 素直な `needs: 2` の書き方は、今も警告なしに強い判定を出します。直ったのは、正しく書ける形ができたことです。
- 書き出し前のデータの損失 (RPO) は、このロールに書けません。
- 配置の図はロールに `2 of 3 replicas, one per zone` と書きます。アーキテクチャの図はロールをメンバーへの線に展開するので、「R のうち Q」を描きません。
