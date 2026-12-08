# 分散した観測基盤の実験 (Loki、Cortex)

<!-- derived-from ./loki-aws/findings.md -->
<!-- derived-from ./cortex-gcp/findings.md -->

キャッシュの層と分散ストレージの層を持つ構成を infracle でモデルにし、判定と図がどこまで正しいかを確かめた実験です。infracle は直していません。2026-12-08、P21 (5d97e21) の実行ファイルで行いました。

| 構成 | ディレクトリ | 基盤 |
|---|---|---|
| Grafana Loki 3.x (マイクロサービス、TSDB、S3) | [loki-aws](./loki-aws/) | EKS、ap-northeast-1、3 ゾーン |
| Cortex 1.x (ブロックストレージ、GCS) | [cortex-gcp](./cortex-gcp/) | GKE、asia-northeast1、3 ゾーン |

どちらも、期待 (`expected.md`) を公式文書の引用とともに検査の前に書き、手で書いたモデル (`intent.infra`) と、書き方を変えた `probe-*.infra` を比べました。Terraform の生成器は EKS、GKE、S3、GCS、memcached を写さないので、生成されるのはネットワークとロードバランサーだけです。ポッドは手で書きました。

## 約束

- 一部のストリームや系列が書けない (読めない) なら、そのサービスは止まったと数える。
- ポッドはゾーンに置いた `Component`。ゾーンを意識する StatefulSet はゾーンごとに 1 つ。
- 書き込み、読み出し、アラートを別のサービスにする。

## 横断した結果

両方の構成で、同じずれが同じ形で出ました。実際より強い判定を先に並べます。

| ずれ | 判定の向き | Loki | Cortex |
|---|---|---|---|
| **複製のリング (複製数 3、クォーラム 2、ゾーンを意識) を、素直に 1 つのロールで書くと、別のゾーンの 2 台を失っても `met`。** 警告も出ない。正しく書くには、ゾーンごとのロールと、ゾーンの複製を表す論理の部品が要る | 楽観的 | 1 | O1 (store-gateway も同じ) |
| **書き出し前のデータの RPO を書けない。** `replication` は k-of-n のロールに書けない ([rpo.md](../../docs/rpo.md))。回避の書き方は、ポッドのディスクの喪失で `met (loss 0s)` になる (論理の部品に `destroys` が届かない) か、逆に悲観的になる | 楽観的 / 悲観的 | 2 | O2 |
| **時間をおいて効く依存を書けない。** compactor、オブジェクトストレージが止まったときの書き込み。`soft` ではいつまでも `degraded`、hard では数分の再起動も停止に数える | 楽観的 / 悲観的 | 3 | O3 |
| **アーキテクチャの図が読めない。** ロールをメンバーどうしの線に展開するので、線が 120 本 (Loki)、226 本 (Cortex)。`needs` (N のうち M) は描かれない。論理の部品がリージョンの外に描かれる | 図 | 5 | O4 |
| 1 つのプロキシがパスで振り分ける (nginx の gateway) と、`requires` が 1 つの並びなので、悲観的になるか図が切れる | 悲観的 | 4 | なし |
| 再スケジュールされるポッドの置き場所 (「生きているゾーンのどれか」) を書けない | 悲観的 | なし | 7c |
| 1 つの基底で、ベンダーの SLA と見積もりを混ぜられない | 判定なし | 5c | なし |

正しく出たもの:

- 1 つのゾーン、リージョン、2 つのゾーンを失う判定。キャッシュを `soft` と `degradedBelow` で書いた縮退。Consul のクォーラム (2 of 3)。
- オブジェクトストレージは、カットセットにも図にも単一障害点として出ます。
- P21 の入口のロールは、Cortex の GCP ロードバランサーで生成され、サービスが依存できました。

## 直したもの

- **複製のリング (P22、[replicas.md](../../docs/replicas.md)):** ロールの項目 `replicas` と `spreadOver` で、「複製数 3、クォーラム 2、ゾーンを意識」を 1 つのロールで書けるようになりました。`loki-aws/probe-ring-replicas.infra` と `cortex-gcp/probe-ring-replicas.infra` は、手で書いた 3 段の形 (`intent.infra`) を書き直したものです。論理の部品が入る行を除いて、判定、カットセット、稼働率が `intent.infra` と同じになりました。比べ方は [same_ring.py](./same_ring.py) の冒頭にあります。Cortex では、使われなくなった `ZoneShard` の警告 1 行も除きます。素直な `needs: 2` の書き方は、今も警告なしに強い判定を出します。

- **書き出し前のデータの損失 (P23、[replicas.md のデータの損失](../../docs/replicas.md#データの損失)):** `replicas` のロールに `replication: "sync"` を書けるようになりました。`loki-aws/probe-rpo-replicas.infra` (6 つ) と `cortex-gcp/probe-rpo-replicas.infra` (4 つ) の損失は、`expected.md` のデータ損失の表の 8 行と同じです。Loki で足した 2 つも期待どおりで、別ゾーンの 2 台のディスクの喪失は書き出しの間隔 (2h)、同じゾーンの 2 台は 0 と出ます。

- **時間をおいて効く依存 (P24、[delayed.md](../../docs/delayed.md)):** `requires` に `soft(X, 1h)` を書けるようになりました。`X` が止まると縮退し、`maxRepair` から見て 1h より長く止まると止まります。`cortex-gcp/probe-delay*.infra` は `expected.md` の D1〜D9 を、`loki-aws/probe-delay*.infra` は L1〜L4 を再現しました。compactor (`maxRepair: 10m`) は Query を縮退させるだけで、カットセットに入らず、Query の想定停止は soft のときと同じ 46.2 分です。`maxRepair` のない GCS と S3 への猶予は、hard と同じ判定と稼働率になります。短い停止を問うときは、`maxRepair` を上書きした変種 (`probe-delay-gcs30m.infra`、`probe-delay-s3-30m.infra`) で問います。compactor は `scope: "global"` に置きました。ゾーンに置くと、ゾーンの喪失が長い停止に数えられます (行 7c のずれ)。 Cortex の `survives(Alerting, S5LoseGcsBlocks)` は、intent の `met [up]` から `unmet [down]` に変わりました。ingester のポッドに付けた猶予は、書き込みだけでなく ruler が読む側も止めるからです。1 つの部品に `requires` の並びが 1 つしかないずれ (Loki の 4) と同じ形です。

- **アーキテクチャの図 (P25、[diagram.md](../../docs/diagram.md#問い)):** 図ごとに答える問いを分けました。アーキテクチャの図は、フェイルオーバーでないロールを `2 of 3 replicas, one per zone` と書いた 1 つの節点に畳み、メンバーを描きません。線は Loki で 120 本から 28 本 (`probe-ring-replicas.infra` では 147 本から 25 本)、Cortex で 226 本から 42 本 (同じく 265 本から 26 本) になりました。メンバーだけが置かれていたゾーンの箱は描きません。配置の図は依存の線とロールの節点を描かず、部品の箱に `fulfils IngQuorum` と書き、ゾーンの中を 6 つずつ縦に積みます。Cortex の配置の図の線は 146 本から 0 本 (積むための描かれない線を除く) になりました。`intent.infra` の 3 段の形では、論理の部品 (`IngZoneA` など) がどこにも置かれていないので、それを畳んだ節点 `IngQuorum` は今もリージョンの外に描かれます。`replicas` で書けば、論理の部品はありません。`Ingest --> Prometheus` の線と、ゾーン b が真ん中に来る並びは、直していません。

## 確かめたこと

主な指摘は、メインのセッションで再現しました。

- `loki-aws/probe-ring-flat.infra`: `survives(Ingest, LoseIngA1C1): met [up]`
- `loki-aws/probe-rpo-pairs.infra`: `meetsRpo(Ingest, DestroyPvA1C1): met (loss 0s ...)`
- `cortex-gcp/probe-flat-ring.infra`: `survives(Ingest, S2LoseIngA0B0): met [degraded]`、`survives(Query, S9LoseSgOnePerZone): met [degraded]`
- `cortex-gcp/probe-rpo-failover.infra`: `meetsRpo(Ingest, DestroyZoneAB): met (loss 0s ...)`

2 つの作業とも `findings.md` を書くことを実行環境に止められたので、報告された全文をメインのセッションが書き写しました。
