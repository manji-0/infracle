# infracle

<!-- derived-from ./docs/design.md -->

infracle は、インフラの構成を型付きの宣言で書き、サービスの稼働率、障害の組み合わせ、障害耐性、侵害耐性を検査する DSL とツールです。Terraform の state からモデルの骨組みを作り、モデルと state の食い違いも見つけます。

答える問いは次のとおりです。

- サービスの稼働率はいくつか。SLO を満たすか。
- どの障害の組み合わせでサービスが止まるか。単一障害点はどれか。
- 名前を付けた障害 (1 ゾーンの全断など) のあと、サービスは動き続けるか、縮退するか。
- 任意の n 個の障害に耐えるか。フェイルオーバーの順序のような時間の性質を満たすか。
- 攻撃者が標的につながるには、どの部品を乗っ取る必要があるか。

## 例

同じゾーンに VM を 2 台置いた API です ([samples/shared-zone](./samples/shared-zone/shared-zone.infra))。

```ts
module demo.shared_zone

const Az1: Zone = { label: "zone a", estimate: 99.95 }

const Vm1: Component = { label: "vm 1", type: "vm", estimate: 99.9, in: Az1, fulfils: Web }
const Vm2: Component = { label: "vm 2", type: "vm", estimate: 99.9, in: Az1, fulfils: Web }

const Web: Role = { label: "web", needs: 1 }

const Api: Service = { label: "API", slo: 99.99, window: 30d, requires: [Web] }

tolerates(Api, 1)
```

```console
$ infracle avail samples/shared-zone/shared-zone.infra
service Api "API"
  basic events:            3: Az1, Vm1, Vm2
  availability (exact):    99.94990%
  ...
  slo 99.99% / 30d: unmet  (expected downtime 21.6 min, budget 4.3 min)

$ infracle cuts samples/shared-zone/shared-zone.infra
service Api "API"
  minimal cut sets (size <= 3): 2
    {Az1}
    {Vm1, Vm2}
```

辺に沿って稼働率を掛けると 99.99978% になり、SLO を満たすように見えます。2 台が同じゾーンに頼ることを数えないからです。infracle は、ゾーンと各部品の故障を独立な基本事象とし、構造関数が真になる確率を BDD で厳密に計算します。考え方は [docs/design.md](./docs/design.md) にあります。

## 使い方

ビルドには Rust (edition 2021) が要ります。

```sh
cargo build --release
target/release/infracle --help
```

| コマンド | 内容 |
|---|---|
| `check` | 構造の誤りと警告 |
| `avail` | 各サービスの厳密な稼働率、フェイルオーバーの項、SLO の判定 |
| `cuts` | 各サービスと各フローの最小カットセット |
| `impact` | 基本事象ごとに止まるか縮退するサービスと、稼働率への重要度 |
| `paths` | 経路表をたどった各フローの経路 |
| `verify` | 稼働率、カットセット、すべてのアサーションと性質 |
| `compromise` | 最小の侵害集合と、各 `resistsCompromise` の判定 |
| `diagram` | Mermaid の図。`--view architecture` は、リクエストの通り道の順に描くレビュー用の構成図。単一障害点に印を付ける |
| `import terraform` | Terraform の state からモデルの骨組みを書く (AWS、GCP、Cloudflare) |
| `drift` | `terraform` のアドレスを持つ宣言と state の食い違い |
| `lsp` | 言語サーバー |
| `presets` | 組み込みモジュール (`aws`、`gcp`、`cloudflare`) の型の一覧 |

終了コードは、すべて met なら 0、unmet かエラーがあれば 1、not decided があり unmet がなければ 2 です。not decided を met とみなすことはありません。フラグと出力の形は [docs/cli-reference.md](./docs/cli-reference.md) にあります。

## 文書

| 文書 | 内容 |
|---|---|
| [design.md](./docs/design.md) | 設計の核: 基本事象、構造関数、言語、検査 |
| [language-reference.md](./docs/language-reference.md) | 言語の参照 |
| [cli-reference.md](./docs/cli-reference.md) | CLI の参照 |
| [temporal.md](./docs/temporal.md) | 時相性質とネイティブの探索器 |
| [degraded.md](./docs/degraded.md)、[metrics.md](./docs/metrics.md) | 縮退、影響範囲と重要度、停止の頻度と長さ |
| [rto.md](./docs/rto.md)、[rpo.md](./docs/rpo.md)、[corruption.md](./docs/corruption.md) | RTO、RPO、論理的な破損 |
| [network.md](./docs/network.md)、[compromise.md](./docs/compromise.md) | ネットワークの層と侵害耐性 |
| [terraform-flow.md](./docs/terraform-flow.md) | Terraform の構成にモデルを追従させる手順と CI での検査 |
| [terraform.md](./docs/terraform.md)、[cloudflare.md](./docs/cloudflare.md) | Terraform からの生成と食い違いの検査 |
| [presets.md](./docs/presets.md)、[import.md](./docs/import.md)、[variants.md](./docs/variants.md) | 組み込みモジュール、利用者のモジュール、変種 |
| [formal.md](./docs/formal.md) | Lean 4 による証明と、実装との対応 |
| [lsp.md](./docs/lsp.md)、[diagram.md](./docs/diagram.md) | 言語サーバーと図 |
| [roadmap.md](./docs/roadmap.md) | 実装の段階と進み具合 |

## リポジトリの構成

| パス | 内容 |
|---|---|
| `crates/infracle-syntax` | 構文解析 |
| `crates/infracle-core` | 解決、検査、稼働率、カットセット、時相、侵害耐性、Terraform |
| `crates/infracle-emit` | 図の出力 |
| `crates/infracle-lsp` | 言語サーバー |
| `crates/infracle-cli` | CLI と結合テスト |
| `presets/` | 組み込みモジュール `aws`、`gcp`、`cloudflare` と、数値の出典 |
| `proofs/lean/` | Lean 4 の証明 |
| `samples/` | サンプルのモデル。各ファイルの `// expect:` が期待する判定 |
| `prototype/` | 設計の数値を再現する試作と、Terraform の fixture |
| `scripts/` | 出力の基準 (`snap.sh`) などの補助 |

## 開発

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --workspace -- -D warnings
cargo test --workspace
```

`scripts/snap.sh OUT_DIR` は、リポジトリが固定するすべての CLI の出力を書き出します。変更の前後で `cmp` が全ファイル一致すれば、出力を変えていません。

## ライセンス

MIT (`Cargo.toml` の `license`)。
