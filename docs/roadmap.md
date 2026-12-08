# infracle 実装計画

<!-- derived-from ./design.md -->

この計画は、[design.md](./design.md) の設計を Rust のツールとして段階的に実装する順序を定めます。各段階は、検証できる 1 つの変更です。段階を終えるたびに、その段階が書いた文書と、この計画のチェックボックスを更新します。

## 決まったこと

2026-12-03 に operator が次を決めました。

- 時相性質の検証を含めます。rdra-ish と同じく、TLC に頼らないネイティブの探索器を実装します。設計は [temporal.md](./temporal.md) にあります。
- 縮退の意味論は、Lean 4 で安全性を証明してから Rust に実装します。実装するかどうかは段階ごとに判断します。
- 実装は文書を書きながら段階的に進めます。

## 段階と依存

| 段階 | 内容 | 依存 | 触るファイル |
|---|---|---|---|
| P1 | 構文、静的検査、構造関数、稼働率、カットセット、アサーション、CLI | なし | `Cargo.toml`, `crates/`, `scripts/gen-oracle.sh`, `docs/language-reference.md`, `docs/cli-reference.md` |
| P2 | Lean 4 による構造関数と縮退の意味論の証明 | なし | `proofs/lean/` |
| P3 | 時相性質のネイティブ探索器 | P1 | `crates/infracle-core/src/temporal/`, `crates/infracle-cli/`, `docs/temporal.md`, `samples/` |
| P4 | 縮退の Rust 実装 | P1, P2 | `crates/infracle-core/`, `docs/language-reference.md` |
| P5 | 図、LSP | P1 | `crates/infracle-emit/`, `crates/infracle-lsp/` |
| P6 | プロファイルと組み込みプリセット (`profile`、`from`、`import aws`) | P1 | `crates/infracle-syntax/`, `crates/infracle-core/src/resolve.rs`, `crates/infracle-cli/`, `presets/`, `docs/presets.md` |
| P7 | 影響範囲と重要度 (`impact`) | P1 | `crates/infracle-core/src/analysis.rs`, `crates/infracle-cli/`, `docs/metrics.md` |
| P8 | 停止の頻度と長さ | P7 | `crates/infracle-core/`, `docs/metrics.md` |
| P9 | RTO の検査 | P1 | `crates/`, `samples/`, `prototype/rto_proto.py`, `docs/rto.md` |
| P10 | RPO の検査 | P9 | `crates/`, `samples/`, `docs/rpo.md` |
| P11 | 論理的な破損と保持期間 | P10 | `crates/`, `samples/rpo/`, `prototype/rto_proto.py`, `docs/corruption.md` |
| F | 形式化、リファクタ、証明。詳細は [F の節](#f-形式化リファクタ証明) | P2, P9 | `crates/infracle-core/`, `proofs/lean/`, `docs/formal.md`, `scripts/snap.sh` |
| P12 | 利用者モジュールの `import` (ライブラリの `export interface`) | P6 | `crates/infracle-core/src/resolve/`, `crates/infracle-cli/`, `samples/library/`, `docs/import.md` |
| P13 | 最小カットセットを BDD から取り出す | P4, F2 | `crates/infracle-core/src/analysis.rs`, `crates/infracle-core/src/bdd.rs`, `proofs/lean/`, `docs/formal.md` |
| P14 | モデルの境界と変種の共有 | P5, P12 | `crates/infracle-cli/src/load.rs`, `crates/infracle-lsp/src/workspace.rs`, `docs/cli-reference.md` |
| P15 | 侵害耐性の Cloudflare からの生成 (S2c) | S2b, C2 | `crates/infracle-core/src/terraform/`, `docs/compromise.md`, `docs/cloudflare.md`, `samples/` |
| P16 | キューとトピックの生成 (S3b は AWS、S3c は GCP) | S3a, S2a, S2b | `crates/infracle-core/src/terraform/`, `docs/compromise.md`, `samples/` |
| P17 | 既存のサンプルをネットワークの層で書き換える (N3) | N1 | `samples/network/`, `docs/network.md` |
| P18 | 言語サーバーから分析を呼ぶ | P5 | `crates/infracle-lsp/`, `docs/lsp.md` |
| P19 | アーキテクチャの図 | P5, N3 | `crates/infracle-emit/`, `crates/infracle-cli/tests/`, `docs/diagram.md`, `samples/metrics/shop-routed.infra` |
| P20 | Terraform と付き合う流れ (生成し直しても手の変更が残る置き方、CI での検査) | T1, B1 | `crates/infracle-cli/src/terraform.rs`, `docs/terraform-flow.md`, `samples/terraform-flow/` |
| P21 | ロードバランサーの入口と転送先への依存 | S2a, S2b, P20 | `crates/infracle-core/src/terraform/`, `docs/terraform.md`, `samples/terraform*/` |
| P22 | 複製のリング (`replicas`、`spreadOver`) | P4, F3 | `crates/infracle-core/`, `crates/infracle-emit/`, `docs/replicas.md`, `docs/language-reference.md`, `samples/replicas/` |
| P23 | 複製のリングのデータ損失 (`replicas` と `replication: "sync"`) | P10, P22 | `crates/infracle-core/src/loss.rs`, `crates/infracle-core/src/recovery.rs`, `docs/replicas.md`, `docs/rpo.md`, `samples/replicas/` |
| P24 | 時間をおいて効く依存 (`soft(X, 1h)`) | P4, P9 | `crates/infracle-core/src/circuit.rs`, `crates/infracle-core/src/recovery.rs`, `crates/infracle-syntax/`, `docs/delayed.md`, `docs/language-reference.md`, `samples/delayed/` |
| P25 | 図ごとに答える問いを分ける (アーキテクチャの図でロールを畳む、配置の図から依存の線を外す) | P19, P22 | `crates/infracle-emit/`, `crates/infracle-cli/tests/diagram.rs`, `docs/diagram.md` |

P1 と P2 は互いに独立で、並行して進めます。P3 と P4 は P1 の上に積みます。

## 共通の形

<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->

すべての検査は 1 つの `Circuit` を読みます。`Circuit` は、モデルから作るゲートの有向非巡回グラフです。

```rust
pub enum Gate {
	Event(EventId),                          // 基本事象が稼働している
	And(Vec<Edge>),                          // Edge は GateId と soft かどうか
	AtLeast { k: u32, spare: u32, of: Vec<GateId> },   // k-of-n。spare は degradedBelow - needs
	Failover { role: RoleId, k: u32, spare: u32, members: Vec<GateId>, primary: usize },
}
```

- 静的な検査 (稼働率、カットセット、`survives`、`tolerates`) は、`Failover` を `AtLeast { k: needs, spare }` として読みます。
- P3 の探索器は、`Failover` をロールの状態 (現用系、切替中か) から読みます。こうすると、静的な検査と時相の検査が同じ回路を共有します。
- `Circuit` は基底 (`estimate` または `sla`) ごとに 1 つ作ります。soft 依存の扱いは、評価のときに `Mode` (`Core` または `Full`) で選びます。

数値は有理数で厳密に扱います。百分率の文字列は有理数に直接変換し、浮動小数点を経由しません。

## P1 構文と静的検査

- [x] 依存: なし
- [x] ファイル: `Cargo.toml`, `crates/infracle-syntax/`, `crates/infracle-core/`, `crates/infracle-cli/`, `crates/infracle-cli/tests/`, `scripts/gen-oracle.sh`, `docs/language-reference.md`, `docs/cli-reference.md`
- [x] 変更: `.infra` を読み、`check`、`avail`、`cuts`、`verify` を実行する CLI `infracle`
- [x] 見える結果: `infracle verify samples/checkout/checkout.infra` が、プロトタイプと同じ数値と判定を出す
- [x] 検証: 全サンプルの `// expect` 行と CLI の判定を照合する統合テスト。プロトタイプの出力との数値照合。数値の欠け、`mtbf` の欠け、`requires` の閉路の 3 つの制御

## P2 Lean 4 による証明

- [x] 依存: なし
- [x] ファイル: `proofs/lean/`
- [x] 変更: 構造関数と 3 値の縮退レベルを Lean 4 で定義し、性質を証明する
- [x] 見える結果: `lake build` が `sorry` なしで通る
- [x] 検証: `lake build` の終了コード 0。`grep -r sorry proofs/lean` が空。証明した定理の一覧を `proofs/lean/README.md` に書く

証明する性質は次のとおりです。

1. 構造関数は故障集合について単調である。故障を増やしても、停止したノードは稼働に戻らない。最小カットセットを大きさの昇順に列挙する手順は、この性質に依存する。
2. 3 値レベル (down < degraded < up) は故障集合について単調である。
3. レベルが degraded 以上であることは、hard 依存だけの構造関数が真であることと同値である。
4. レベルが up であることは、soft 依存も hard とみなした構造関数が真であることと同値である。
5. 容量の縮退 (`needs k`、`degradedBelow: m`。メンバーが m 台未満なら degraded) を加えても、性質 2 から 4 が成り立つ。

## P3 時相性質のネイティブ探索器

- [x] 依存: P1 のマージ
- [x] ファイル: `crates/infracle-syntax/`, `crates/infracle-core/src/temporal/`, `crates/infracle-core/tests/`, `crates/infracle-cli/`, `scripts/gen-oracle.sh`, `docs/temporal.md`, `docs/language-reference.md`, `docs/cli-reference.md`, `samples/failover/`
- [x] 変更: [temporal.md](./temporal.md) の遷移系、性質、探索アルゴリズム
- [x] 見える結果: `infracle verify samples/failover/failover.infra` が、フェンシングなしの構成でスプリットブレインの反例を出し、`infracle verify samples/failover/failover-fenced.infra` が、フェンシングありの構成で met を出す。ディレクトリ全体は読めない。同じ ID を宣言するファイルが `DuplicateDeclaration` になるので、1 ファイルずつ検査する
- [x] 検証: 反例の自己検査 (再生と公平性の検査)。プロトタイプの判定、状態数、最短の経路との照合。静的な `tolerates` との照合。状態数の上限が `not decided` になる制御

## P4 縮退の Rust 実装

- [x] 依存: P1 と P2 のマージ
- [x] 設計: [degraded.md](./degraded.md)
- [x] 変更: P2 で証明した 3 値レベルを `Circuit` の評価に入れる。`survives` の degraded 判定を、soft 依存の 2 回評価からレベル評価に置き換える
- [x] 検証: P2 の性質 3 と 4 を、ランダムな回路に対するプロパティテストで Rust 側でも確かめる (`circuit.rs`)。`Circuit::level` と構造関数を、Lean の評価器の答え (`proofs/lean/oracle/level.json`) とすべてのゲートで照らす (`circuit/level_oracle.rs`)
- [x] 判定への影響: `.fullyUp()` のない検査は、met と unmet が入れ替わらない。変わるのは `survives` のレベル、`avail` の `fully up` の確率、`impact` の影響範囲の `degraded` の列 ([degraded.md](./degraded.md#rust-の変更))
- [x] 段 A (Rust): 回路を基底ごとに 1 つにし、`SoftMode` を `Mode` (`Core`、`Full`) の読み分けに置き換える。`Circuit::level` を足し、`survives` が使う。出力は基準と 1 バイトも変わらない
- [x] 段 L (Lean、A と並行): `Gate.failover` に `spare` を足し、静的な読みが `atLeast k spare` であることを示す。`Circuit.level` を呼ぶ照合用の実行ファイルと、照合ファイル `proofs/lean/oracle/level.json`
- [x] 段 B (A の後): `avail` の `full (soft deps up)` を `fully up` に改める。出力の差はその行だけ
- [x] 段 C (A と L の後): `degradedBelow`、`DegradedBelowUnderNeeds`、`DegradedBelowUnreachable`、`--basis sla` で読まれない句の警告 (`DegradedBelowUnderSla`)。Rust の `level` を照合ファイルと照らすテスト。既存の出力は変わらず、新しいサンプルが増える
- [x] 段 D (C の後): `survives` と `tolerates` のチェーンメソッド `.fullyUp()`。レベルが `up` であることを求め、`tolerates` は `Mode::Full` の最小カットセットを数える。`--basis sla` で畳まれた `degradedBelow` を読むときは `not decided`。プロトタイプにも実装し、`degraded.infra` で照合する

## P5 図と LSP

- [x] 依存: P1 のマージ
- [x] 設計 (構成図): [diagram.md](./diagram.md)
- [x] 設計 (言語サーバー): [lsp.md](./lsp.md)。実装は [P12](#p12-利用者モジュールの-import) の後 (済み)
- [x] 変更 (構成図): `infracle diagram`。`crates/infracle-emit/`
- [x] 変更 (言語サーバー): `infracle lsp`、`crates/infracle-lsp/`。`Model.refs`、`check::diagnose`
- [x] 検証 (構成図): 図のスナップショットテスト
- [x] 変更 (言語サーバー 2 段目): 補完、名前の変更、ディスク上の変更の通知。設計は [lsp.md](./lsp.md#2-段目-補完名前の変更ディスクの変更)
- [x] 検証 (言語サーバー): 全サンプルで診断が `check` と一致、JSON-RPC の統合テスト、Neovim (`scripts/nvim-lsp-check.lua`)

## P12 利用者モジュールの import

<!-- derived-from ./import.md -->

- [x] 依存: P6 のマージ
- [x] 設計: [import.md](./import.md)
- [x] 変更: `from "./x.infra"` で利用者のライブラリ (`export interface` を持つファイル) を読む。ライブラリはディレクトリのモデルのメンバーにならない。`ImportCycle`。`resolve::load` は読み手を引数で受ける
- [x] 検証: 既存の出力 936 ファイルが変わらない。`import` したモデルと直接書いたモデルの出力が一致する。誤りの例がそれぞれ決まった診断を出す

## P13 最小カットセットを BDD から取り出す

<!-- constrained-by ./formal.md -->

最小カットセットを、候補の組み合わせの総当たり (`minimal.rs` の `minimal_sets`) ではなく、BDD の再帰で取り出します。総当たりは `C(n, k)` 回 BDD を評価するので、事象が多いと遅くなります。

| 形 | k=3 前 | k=3 後 | k=4 前 | k=4 後 |
|---|---|---|---|---|
| 30 ロール × 4 台、3 ゾーン (事象 123) | 0.20 秒 | 0.00 秒 | 6.60 秒 | 0.00 秒 |
| 40 ロール × 4 台、3 ゾーン (事象 163) | 0.53 秒 | 0.00 秒 | 25.26 秒 | 0.00 秒 |
| 1 ロール 40 台、`needs: 37` (カットセット 91,391) | 0.00 秒 | 0.00 秒 | 4.67 秒 | 0.05 秒 |

測り方: `da2c932` 以降の main の release ビルドで `infracle cuts --max-cut k`、`/usr/bin/time -p` の real。モデルの生成器は `scripts/bench/cutsets_tiers.py` (`30 4` と `40 4`) と `scripts/bench/cutsets_wide.py` (`40`)。「後」は段 R のあとで、作業前のバイナリと交互に 3 回ずつ測った値です。作業前のバイナリは、同じ回で 0.15〜0.16 秒、4.92〜5.36 秒、0.47〜0.52 秒、21.03〜21.93 秒、0.00 秒、4.55〜4.63 秒でした。出力はどれも一致します。

作業前の 163 事象、k=4 の実行では、時間の約 8 割が、見つけた集合を含む組を探す走査 (`covered`) でした。計装して測ると、走査が 19.6 秒、BDD の評価が 5.5 秒 (評価 28,368,807 回、飛ばした組 695,561) です。

サンプルは、全 39 モデルの `cuts`、`cuts --max-cut 5`、`verify` を両方の基底で (234 通り)、作業前と交互に 15 回ずつ走らせ、最小値で比べました。合計は 714.6 ミリ秒と 716.6 ミリ秒で、10% かつ 1 ミリ秒を超えて遅くなったものはありません。差がいちばん大きい `samples/failover/failover-checkout.infra` の `verify` (0.38 ミリ秒) は、60 回ずつ 3 度測り直すと、差は ±0.07 ミリ秒の揺れでした。

- [x] 依存: P4 と F2 のマージ
- [x] 段 R (Rust): `analysis.rs` の `cut_sets` だけを、BDD の再帰に置き換える。大きさの上限は再帰の中で使い、メモは (ノード、残りの大きさ) で引く。上限のない集合族は作らない。`only` に入らない事象は、今と同じく常に稼働とする。出力の順は、大きさ、次に名前の順で、取り出したあとに並べる。`tolerates` の反例は、その最初の集合。`not decided` になる道は増やさない。侵害集合 (`compromise.rs`) は `minimal_sets` のまま
- [x] 段 R の前提の確かめ: 取り出した答えが止める集合の全体を表すことは、止める関数が単調であることに頼る (Lean の `stops_upward_closed`、`CutTree.pred_iff_covered`)。取り出しの正しさそのものは単調性に頼らない (段 L2)。Rust の BDD がこれを満たすことを、テストで確かめる。サービスとフロー、`Core` と `Full`、両方の基底で、BDD のすべてのノードについて low ⇒ high
- [x] 段 L2 (Lean、R と並行): 決定木 (共有のない BDD) の上の再帰を定義し、単調性を仮定して、大きさ `k` 以下の答えが F2 の仕様 (`Minimal` の最小集合) とちょうど一致することを示す。メモと共有は Rust の側の橋として残す。結果: `CutTree.mem_minsol`。一致に単調性は要らず、要るのは読み 1 回 (道ごとに同じ事象を 2 回調べない) だけだった。単調性は、答えが関数を表すこと (`CutTree.pred_iff_covered`) と、含むかの判定を `low` の評価に置き換えることに要る ([Lean の README](../proofs/lean/README.md#決定木からの取り出し))
- [x] 検証: 作業前の出力 1040 ファイルが 1 バイトも変わらない。ランダムな回路 (フェイルオーバー、`spare`、soft の辺、両方の読み方、ランダムな `only`、k は 0 から n+2) で、新しい取り出しと `minimal_sets` が一致する。作業前のバイナリとの差分スイープ (`--max-cut` は 5 まで、`tolerates`、`.fullyUp()`、`.over()` を含むモデル) で差が 0。上の表の 3 つの形と、どのサンプルも遅くならない。結果: 1040 ファイルが `cmp` で一致。`bdd.rs` の `false_sets_are_the_minimal_sets_of_the_circuit` が一致し、包含の判定を外すと失敗する。`scripts/sweep-cutsets.py` (ランダムなモデル 1,000 個とサンプル) の 12,468 回で差は 0、包含の判定を外したビルドでは 1,068 回中 483 回が食い違う

## P14 モデルの境界と変種の共有

<!-- constrained-by ./lsp.md#モデルの範囲 -->

`samples/checkout/` と `samples/failover/` のファイルは、1 つのモデルを分けたものではなく、同じ設計の変種 (元、修正版、停止版など) です。`module` の名前も、期待する答えの行も別々です。ディレクトリとして渡すと `DuplicateDeclaration` で止まっていたのは、CLI が `MODEL` のないディレクトリも 1 つのモデルとして読み、言語サーバーと規則が違ったためです。`const` を取り込めないことは原因ではありません。

- [x] 段 A: CLI も `MODEL` のあるディレクトリだけを 1 つのモデルとして読む。`MODEL` のないディレクトリは、案内を出して読まない。モデルのディレクトリの下の、自分の `MODEL` を持つディレクトリは別のモデルとし、CLI と言語サーバーが同じ関数 (`model_files`) でファイルを集める ([cli-reference.md](./cli-reference.md#model))。検証: 出力 1040 ファイルが変わらない (`MODEL` のないディレクトリを渡す実行がない)。`MODEL` のない `samples/checkout` と、入れ子の `MODEL` の CLI と言語サーバーのテスト
- [x] 段 B1: 変種どうしの共有。設計は [variants.md](./variants.md)。もとのモデルを `extends "./x.infra"` で丸ごと受け継ぎ、`override const` で宣言を差し替え、`delete` で宣言と検査を取り除く。取り除いた名前がまだ参照されていれば `DeletedInUse` とし、黙って落とさない。言語サーバーは変種ともとのファイルを 1 つのモデルとして解決し、定義へ移動がもとの宣言に届く。検証: 出力 1040 ファイルが変わらない。`samples/variants/` の 6 つの変種が、手で写した今の変種と、パス、行と列を除いて同じ出力になる (足した宣言が後ろに並ぶ `diagram --view placement` の 3 つだけは、同じ行の並びが違う)。誤りの表の全行のテスト
- [x] 段 B2: 言語サーバーの、もとのファイルの位置の診断を変種の `extends` の文字列に出すことと、もとのファイルでの名前の変更が、`override` と `delete` に書いた変種まで届くこと。検証: 出力 1196 ファイルが変わらない。`crates/infracle-cli/tests/lsp_variants.rs` の 10 個のテスト (`extends` への診断と、もとのバッファを編集したときの再送、もとの宣言と `override const` と `delete` のどこからでも同じ名前の変更、検査の引数、変種での衝突の拒否、参照の一覧、変種とそのもとの全名前の往復 83 個)。Neovim の確認スクリプトに変種の 5 項目

## P15 侵害耐性の Cloudflare からの生成

<!-- constrained-by ./compromise.md#段階 -->
<!-- constrained-by ./cloudflare.md#c2-terraform-からの生成 -->

[compromise.md](./compromise.md#段階) の S2c です。S2a (AWS) と S2b (GCP) と同じく、`infracle import terraform` が Cloudflare のリソースから侵害の道を書き、`infracle drift` がそれを比べます。

- [x] 依存: S2b と C2 のマージ
- [x] 設計: [compromise.md](./compromise.md#s2c-cloudflare-からの生成)。言語への追加はない。ゾーンは `forwardsTo` でプロキシするロードバランサーとレコードのロールに中継する。Cloudflare の IP の範囲はすべての利用者が使うので、その範囲を許す規則は `Internet` を許すと読む (推論。手で書いたモデルで、自分のゾーンだけを許す読みとの違いを確かめた)
- [x] 準備: fixture `prototype/terraform/cfsecure.tf` (本物の `plan`、`make_cfsecure_state.py` で `gsecure` の state とつなぐ)、試作 `cf_import.py`、期待する出力 `cfsecure.expected.infra` と `cfsecure.intent.infra`。例の 5 つの判定を、S2c の読み、`forwardsTo` のない S2c、自分のゾーンだけの読み、S2c より前の生成で比べた。ゾーンの中継が効くのは `.from(SubnetworkApp)` の検査。既存の state で試作が変えるのは edge の 1 行だけ。食い違いの表は実装で確かめる
- [x] 変更: 生成と食い違いの検査、サンプル `samples/terraform-cloudflare-secure/`
- [x] 検証: `scripts/snap.sh` で作業前と比べ、変わったのは `import.edge.out` の 1 行だけ。`terraform_cfsecure.rs` が期待するファイルとの一致、例の判定、食い違いの表の全行を確かめる

## P16 キューとトピックの生成

<!-- constrained-by ./compromise.md#s3-メッセージを通る道 -->

[compromise.md](./compromise.md#s3-メッセージを通る道) の S3b (AWS の SQS、SNS、IAM のポリシー) と S3c (GCP の Pub/Sub、Cloud Run と関数、IAM の付与) です。

- [x] 依存: S3a のマージ
- [x] 準備 (S3b): fixture `prototype/terraform/qsecure.tf` (本物の `plan`、`make_qsecure_state.py` で `secure` の state とつなぐ)、試作 `q_import.py`、期待する出力 `qsecure.expected.infra` と `qsecure.intent.infra`
- [x] 設計 (S3b): [compromise.md](./compromise.md#s3b-aws-からの生成)。言語への追加はない。IAM のポリシーとリソースのポリシーから `senders` と `sendersAll` を読み、AWS 管理ポリシーは 5 つの中身を表に持つ。`"*"` にサービスに限る条件が付くものは送れる者に数えない (推論)。別のアカウントは外部の部品。S3a に 1 つ足す (チャネルの受け手は網に付かなくても判定する)。例の 10 の判定を、S3b、S3a のまま、表なし、条件を読まない、受信の権限も受け手と読む、の 5 つで比べた。食い違いの表は実装で確かめる
- [x] 変更 (S3b): S3a への追加、生成と食い違いの検査、サンプル `samples/terraform-queue-secure/`
- [x] 検証 (S3b): 作業前の出力が変わらない。期待するファイルとの一致、例の判定、食い違いの表の全行のテスト (`crates/infracle-cli/tests/terraform_qsecure.rs`)
- [x] 準備 (S3c): fixture `prototype/terraform/pgsecure.tf` (本物の `plan`、`make_pgsecure_state.py` で `gsecure` の state とつなぐ)、試作 `pg_import.py`、期待する出力 `pgsecure.expected.infra` と `pgsecure.intent.infra`
- [x] 設計 (S3c): [compromise.md](./compromise.md#s3c-gcp-からの生成)。言語への追加はない。発行と受信を含むロールは Google の一覧を表に持ち、表にない事前定義のロールは発行しない。pull の受け手はサブスクリプション自身への付与で読む。サブスクリプションはトピックに畳む。別のプロジェクトのサービスアカウントと人は外部の部品。例の 11 の判定を、S3c と選ばなかった 5 つの読みで比べた
- [x] 変更 (S3c): 生成と食い違いの検査、サンプル `samples/terraform-pubsub-secure/`
- [x] 検証 (S3c): 作業前の出力は `gsecure` と `cfsecure` の 2 行のほか変わらない。期待するファイルとの一致、例の判定、食い違いの表の全行のテスト (`crates/infracle-cli/tests/terraform_pgsecure.rs`)

## P17 既存のサンプルをネットワークの層で書き換える

<!-- constrained-by ./network.md#段階 -->

[network.md](./network.md#段階) の N3 です。

- [x] 変更: `samples/metrics/shop.infra` の `EgressA` と `EgressB` を、経路表と接続で書いた版を足す。古い書き方は残す (`samples/metrics/shop-routed.infra`)
- [x] 検証: 10 の判定が `shop.infra` と同じ。道、最小カットセット、稼働率の有理数の等式のテスト (`crates/infracle-cli/tests/network.rs`)。既存の出力が変わらない

## P18 言語サーバーから分析を呼ぶ

<!-- constrained-by ./lsp.md -->

[lsp.md](./lsp.md) が「次の段で決める」とした、`verify` や `avail` の結果を言語サーバーから見せる形です。BDD の計算は重いので、打鍵ごとには走らせません。

- [x] 設計: [lsp.md の 3 段目](./lsp.md#3-段目-分析の結果) (コマンドで呼ぶ、判定を診断で見せる、締め切りと取り消し)
- [x] 実装: [lsp.md の 3 段目の実装](./lsp.md#3-段目の実装)

## P19 アーキテクチャの図

<!-- constrained-by ./diagram.md#アーキテクチャの図 -->

配置の図とネットワークの図は、宣言をそのまま描く確かめ用の図です。レビューや資料に使える構成図として、リクエストの通り道の順に部品を結び、単一障害点を置いた場所に書く図を足します。`samples/metrics/shop-routed.infra` の依存も、通り道の順に書き直します。

- [x] 設計: [diagram.md のアーキテクチャの図](./diagram.md#アーキテクチャの図)
- [x] 実装: `infracle diagram --view architecture`

## P20 Terraform と付き合う流れ

<!-- constrained-by ./terraform-flow.md -->

生成は 1 度きりで、そのあとは `drift` の診断を読んで生成したファイルを手で直す、という手順を改めます。手の変更を、`generated.infra` の変種の `intent.infra` に置き、`generated.infra` は構成が変わるたびに丸ごと書き直します。

- [x] 準備: 試作で、生成し直したときに手の変更がどうなるかを確かめた。`override` したリソースが変われば `drift` が、消えれば `check` が、どちらも `intent.infra` の位置で出す。新しい構文は要らない
- [x] 設計: [terraform-flow.md](./terraform-flow.md)
- [x] 変更: `import terraform` の `-` (標準入力)、`-o`、`--check`。`drift` の `-`。サンプル `samples/terraform-flow/`
- [x] 検証: `crates/infracle-cli/tests/terraform_flow.rs` が、設計の「生成し直しで起きること」の 5 行とコマンドの契約を確かめる。`-o` を使わない `import` と、`drift` の出力は変わらない

## P21 ロードバランサーの入口と転送先

<!-- constrained-by ./terraform.md#入口と転送先 -->

生成したロードバランサーは、転送先のロールを `forwardsTo` に持つだけで、転送先に依存しませんでした。このため、ロードバランサーを使う構成では、手で `requires` を書かないと判定が実際より強く出ました。12 の構成の実験 ([patterns/README.md](../prototype/terraform/patterns/README.md)) で見つかったずれのうち、最も多くの構成に当たるものです。

- [x] 準備: 試作 `prototype/terraform/entry_import.py` を生成したファイルに当て、手で書いた依存と同じ判定になることを `gcp-global-lb-2region` と `gcp-cloudrun-sql` で確かめた。全サンプルで `check` の診断は変わらない
- [x] 設計: [terraform.md の入口と転送先](./terraform.md#入口と転送先)
- [x] 変更: 生成器が `requires` と入口のロールと `// note:` を書く。サンプルの生成したファイル、試作の期待値 (`prototype/terraform/*.expected.infra`)、`compromise.md` と `cloudflare.md` の例を書き直した
- [x] 検証: 試作と生成器の出力が、10 のサンプルと 12 の構成でバイト単位で同じ。`scripts/gen-oracle.sh` が試作の連鎖の最後に `entry_import.py` を当て、テストがその出力と比べる。`terraform.rs` の 2 つのテストが、入口に依存するサービスが転送先を失えば止まること (`requires` を外すと落ちる) と、入口の名前の衝突を確かめる
- [ ] 残り: サービスが接続だけに依存すると、判定は今も強く出る ([入口と転送先](./terraform.md#入口と転送先)の「残る限界」)

## P22 複製のリング

<!-- constrained-by ./replicas.md -->

Loki と Cortex の実験 ([prototype/distributed/README.md](../prototype/distributed/README.md)) で、複製数 3、クォーラム 2 のリングを素直に 1 つのロールで書くと、別のゾーンの 2 台を失っても `met` と出ました。正しく書くには、実在しない論理の部品とゾーンごとのロールが要りました。

- [x] 準備: 手で書いた 3 段の形 (ゾーンのロール、論理の部品、リング) が、Loki 14、Cortex 30 の期待どおりの判定を出すことを実験で確かめた。この形を照合の相手にする
- [x] 設計: [replicas.md](./replicas.md)
- [x] 変更: ロールの項目 `replicas` と `spreadOver`。`Model::quorum` が単位と k を返し、回路 (`circuit.rs`)、復旧時間 (`recovery.rs`)、検査 (`check.rs`)、配置の図の文が読む。新しいゲートはない。サンプル `samples/replicas/`
- [x] 検証: 実験の 2 つのモデルを新しい書き方に直し (`probe-ring-replicas.infra`)、手で書いた形と判定、カットセット、稼働率が同じになった。`crates/infracle-cli/tests/replicas.rs` が、サンプルの 2 つの書き方の一致と、拒む 7 つの形を確かめる。`cross_check.rs` の時間刻みの模擬は、止まった単位を独立に数えて復旧時間と照らす。k の式を `needs` に戻す変異と、単位の復旧を最初のメンバーにする変異で、どちらのテストも落ちる
- [ ] 残り: 素直な `needs: 2` は今も警告なしに強い判定を出す。アーキテクチャの図で「R のうち Q」を描くことは入れていない。リングのデータ損失は P23

## P23 複製のリングのデータ損失

<!-- constrained-by ./replicas.md#データの損失 -->

Loki と Cortex の実験で、書き出し前のデータの損失は書けませんでした。回避の書き方は、別ゾーンの 2 台のディスクを失っても損失 0 と出すか、悲観的に出すかのどちらかでした。

- [x] 準備: 実験の `expected.md` に、検査の前にデータ損失の期待を書いてある (Loki 4 行、Cortex 4 行)。これを照合の相手にする
- [x] 設計: [replicas.md のデータの損失](./replicas.md#データの損失)。[rpo.md](./rpo.md) の「k-of-n は入れない」を書き換えた
- [x] 変更: `replicas` のロールに `replication: "sync"` を許す。`loss.rs` の `role_rule` に、データを失った単位を数える 2 つの行 (`QuorumKept`、`QuorumLost`)。データを失ったリングは復元を待たない (`recovery.rs` の `lost`)。サンプル `samples/replicas/ring-rpo.infra`
- [x] 検証: `prototype/distributed/*/probe-rpo-replicas.infra` が `expected.md` の 8 行と、Loki で足した 2 つ (別ゾーンの 2 台のディスク、同じゾーンの 2 台) を再現した。`rpo.rs` が乱数のリングの損失を、複製の置き方と確認の組の数え上げと照らし、壊すものを増やしても損失が下がらないことを確かめる。`cross_check.rs` の模擬は、データを持つリングが復元を待たないことを独立に数える。`needs` を `replicas` に置き換える変異と、リングに復元を待たせる変異で、それぞれ落ちる
- [ ] 残り: 書き込みの確認がクォーラムより少ない構成は、`needs` の書き方しだいで損失が小さく出る。バックアップを失っても、リングの損失は 0 (書き出し済みのデータはバックアップのロールとして書く)

## P24 時間をおいて効く依存

<!-- constrained-by ./delayed.md -->

Loki と Cortex の実験で、compactor やオブジェクトストレージへの書き出しのように、止まってしばらくしてから効く依存は書けませんでした。`soft` ではいつまでも `degraded` で、hard では数分の再起動も停止に数えました。

- [x] 準備: 実験の `expected.md` に、検査の前に期待を書いてある (Cortex D1〜D9、Loki L1〜L4)。これを照合の相手にする
- [x] 設計: [delayed.md](./delayed.md)
- [x] 変更: `requires` の `soft(X, g)`。`Dep` の `Hold` (hard、soft、猶予つき soft)。回路は `X` への soft の辺と `X@g` への hard の辺を作り、`X@g` は `maxRepair` が `g` 以下の事象を稼働とみなした写し (`circuit.rs` の `Builder::at`)。新しいゲートはない。`meetsRto` は `T(X) > g` のときだけ `T(X)` を数える。図は `soft 1h` の点線。サンプル `samples/delayed/`
- [x] 検証: `prototype/distributed/*/probe-delay*.infra` が Cortex の 9 行と Loki の 4 行を再現した (Query の想定停止 46.2 分は soft の値と同じ、GCS への猶予は hard と同じ値)。`cross_check.rs` の時間刻みの模擬が、回路の `down` と「どこかの時刻で止まる」の一致 (12000 件)、復旧時間の一致を確かめる。`crates/infracle-cli/tests/delayed.rs` が、フェイルオーバー (切り替えが猶予の中なら項が 0、hard と両方なら 1 回)、`--basis sla` (畳んだ事象は猶予で隠れない)、`meetsRpo` を確かめる。時相の照合 (`recovers` と `tolerates`) のモデルにも猶予を入れた。猶予を hard と読む変異、境界を `<` にする変異、入れ子の猶予の時刻を外す変異、復旧時間で猶予を hard と読む変異と境界の変異で、それぞれ落ちる
- [ ] 残り: 停止の長さをシナリオごとに書けない (変種で `maxRepair` を上書きする)。猶予以下の故障の重なりは数えない (楽観的な一次近似)。猶予は故障の時刻 0 から数えるので、入れ子の猶予は悲観的。上限を超える故障は全体を数える (停止 1 回につき最大 `g` 多い)。再スケジュールされるポッドの置き場所 (7c) は書けない

## P25 図ごとに答える問い

<!-- constrained-by ./diagram.md#問い -->

Loki と Cortex の実験で、アーキテクチャの図は線が 120 本から 265 本になり、読めませんでした。ロールを、依存する部品のメンバーごとに、依存されるロールのメンバーごとへの線に展開していたためです。「3 つのうち 2 つ」も描かれていませんでした。1 つの図が、リクエストの流れと、個々の部品の置き場所の両方に答えようとしていたのが原因です。

- [x] 試作: ロールを節点にしてメンバーを残す形 (Cortex のリングで 265 本が 71 本、まだ読めない) と、メンバーを畳む形 (26 本) を比べた。小さなサンプルでは、フェイルオーバーのロールを畳むとプライマリのゾーンが消えた
- [x] 設計: [diagram.md の問い](./diagram.md#問い)。アーキテクチャの図はリクエストの流れ、単一障害点、冗長の形に答える。配置の図は何がどこにあるかに答える
- [x] 変更: アーキテクチャの図は、メンバーが 2 つ以上でフェイルオーバーでないロールを節点に畳み、メンバーの共通のドメインに置く。空になったドメインは、強い単一障害点でなければ描かない。畳んだメンバーの単一障害点は節点に書く。配置の図はロール、サービス、接続、依存の線を描かず、部品に `fulfils` の行を足し、`~~~` で 6 つずつ縦に積む
- [x] 検証: 単体テスト (畳む、フェイルオーバーは畳まない、共通のドメイン、空のドメイン、畳んだメンバーの強い印と弱い印、`fulfils` の行、6 つずつ積む)。8 つの変異でそれぞれ落ちる。全サンプルで、一覧の単一障害点が描かれ印を持つ (畳んだメンバーは節点の行)。Cortex と Loki の図を描画して確かめた
- [ ] 残り: 畳んだロールの線は、メンバーのどれかが持つ依存を合わせたもので、どのメンバーがどれに依存するか (ゾーンごとの NAT など) は描かない。どこにも置かない論理の部品を畳んだ節点は、リージョンの外に出る。サービスから外部の送り手への線 (Cortex の `Ingest --> Prometheus`)。ゾーンの並び順は Mermaid 任せ

## P6 プロファイルと組み込みプリセット

<!-- derived-from ./presets.md -->

- [x] 依存: P1 のマージ
- [x] 変更: `profile` 宣言、`from` 項目、組み込みモジュール `aws` と `gcp` の `import`、`infracle presets`。設計は [presets.md](./presets.md)
- [x] 検証: 展開の等価性、既存の照合出力が不変、全プリセットが診断なしで読めて出典と確認日を持つ

## P7〜P10 主要指標

<!-- derived-from ./metrics.md -->

設計レビューの主要指標を検証できるようにする段階です。範囲と方針は [metrics.md](./metrics.md) にあります。P7、P9、P10、P8、P11 の順に進めます。

- [x] P7 影響範囲と重要度
- [x] P9 RTO。設計は [rto.md](./rto.md)
- [x] P10 RPO。設計は [rpo.md](./rpo.md)
- [x] P8 停止の頻度と長さ。設計は [outage.md](./outage.md)
- [x] P11 論理的な破損と保持期間。設計は [corruption.md](./corruption.md)

## 文法の整理

<!-- derived-from ./grammar.md -->

- [x] 変更: 関係を述語から宣言の項目 (`in`、`fulfils`、`requires`、`backsUp`、`fails`、`destroys`) に移し、時間を引用符なしで書く。設計は [grammar.md](./grammar.md)
- [x] 検証: 全サンプルの `check`、`avail`、`cuts`、`impact`、`verify` の出力が、変換の前後で行と列の番号を除いて一致する。照合用の出力は作り直しても変わらない。変換は `scripts/migrate-grammar.py`

## TypeScript 寄せの記法

<!-- derived-from ./ts-syntax.md -->

- [x] 1 段目: 記法を `interface` と `const` に変え、プロファイルの値をすべて既定値にする。公称型、`extends`、制約 (リテラル、和、型の名前、必須)、新しい診断、古い形への診断。設計は [ts-syntax.md](./ts-syntax.md)
- [x] 検証: 全サンプルの `check`、`avail`、`cuts`、`impact`、`verify` の出力と終了コードが、両方の基底で一致する (`scripts/check-ts-equivalence.sh`)。照合用の出力は、プロトタイプを直したあとで作り直しても変わらない。変換は `scripts/migrate-ts.py`
- [x] 2 段目: 組み込みのプリセットに制約 (`type`、`in: Zone`、`in: Region`、`mode: "failover"`) を足す。どのサンプルも反しない。一覧は [presets.md](./presets.md#プリセットが持つ制約)

## F 形式化、リファクタ、証明

<!-- derived-from ./design.md#意味論の核-基本事象と構造関数 -->
<!-- constrained-by ../proofs/lean/README.md -->

主要な機能の意味を数式で定め、検査が「問題なし (`met`)」と答える根拠を Lean 4 で証明する段階です。リファクタは、Rust の計算の核を Lean の定義と同じ形にするために行います。どのリファクタも出力を 1 バイトも変えません。

### 方針

- 価値の順に証明する。その性質が崩れたときに誤った `met` が出るものを先にする。
- Lean の定理が保証するのは Lean の定義についてだけである。各段で、Rust との橋を次のどちらかで書く。
  - 形が同じ: Rust の手順が Lean の定義とゲートごと、手順ごとに対応している。
  - 照合: ランダムなモデルで、Rust の答えを Lean の定義と同じ仕様 (総当たりなど) と照らすテストがある。
- リファクタの段は、作業前に取った出力の基準と `/usr/bin/cmp` で比べる。表示が当てにならない `diff` の結果は根拠にしない。
- `docs/formal.md` の `file:line` `名前` の参照は、マージの前に `scripts/doc-refs.py docs/formal.md` で確かめる。ずれた参照は `--fix` で名前から行を引き直す。
- Lean のツールチェーンは PATH にない。`~/.elan/toolchains/leanprover--lean4---v4.36.0/bin` を PATH の先頭に置いて `lake build` を実行する。

### 段階と依存

| 段 | 内容 | 依存 | 触るファイル |
|---|---|---|---|
| F0 | 出力の基準を固める | なし | `scripts/snap.sh` (新規) |
| FB | RTO の経路の説明が止まらない不具合を直す (済) | なし | `crates/infracle-core/src/recovery.rs`, `crates/infracle-core/tests/` |
| FD | 主要な機能の意味論の文書 | なし | `docs/formal.md` (新規) |
| F1 | 最小集合の列挙を 1 つにする | F0 | `crates/infracle-core/src/minimal.rs` (新規), `analysis.rs`, `compromise.rs`, `lib.rs` |
| F2 | 最小集合の列挙と閉包の単調性の証明 | F1 | `proofs/lean/Infracle/Minimal.lean` (新規), `Reach.lean` (新規), `CheckAxioms.lean`, `axioms.txt`, `README.md`, `crates/infracle-core/tests/` |
| F3 | `Failover` の k をゲートに持たせる | F0 | `crates/infracle-core/src/circuit.rs`, `bdd.rs`, `temporal/`, `proofs/lean/Infracle/Circuit.lean` |
| F4 | RTO の単調性と判定の正しさの証明 | F0, FB | `proofs/lean/Infracle/Recovery.lean` (新規), `crates/infracle-core/tests/` |
| FO | 停止の頻度で、切り替えの回数を正しく数える | FD | `crates/infracle-core/src/analysis.rs`, `docs/outage.md`, `docs/metrics.md`, `prototype/` |
| F5 | `resolve.rs` をパスごとのファイルに分ける | F0 | `crates/infracle-core/src/resolve.rs` → `resolve/` |

F0、FD、FB は最初に、並行して進めます。FO は FD で見つかった不具合を直す段で、FD のあとに進めます。F4 は FB を待ちます。F1、F3、F4、F5 は F0 の上に積み、互いに独立です。ただし F1 と F3 はどちらも `analysis.rs` の近くを触るので、F1 を先にマージします。F2 は F1 のマージを待ちます。FD は、F2 と F4 がマージされるたびに「証明」の欄を更新します。

この段階に入れないもの:

- **RTO を回路の上の評価に移すこと (B1)。** これは振る舞いを保つリファクタではなく作り直しです。回路は基底と soft の扱いごとに作られ、同じゲートをまとめ、SLA のノードを 1 つの事象に畳みます。RTO の計算には、復元、経路の min-max、原因の説明もあります。試作で確かめてから判断します。F4 は、Rust の `solve` の表をそのまま写した Lean の定義の上で証明するので、B1 を待ちません。
- **時相性質の liveness の証明。** 実モデルの遷移系に閉路がないことを、文書でしか確かめていません。確かめてから扱います。
- **RPO の単調性。** RPO は `destroys` について単調ではありません。待機系を壊すと昇格がなくなり、損失が減ることがあるからです。FD で定義を書くだけにします。
- **停止の頻度の計算の不一致。** FD で再現したので、FO の段で直します。

### F0 出力の基準を固める

- [x] 依存: なし
- [x] ファイル: `scripts/snap.sh`
- [x] 変更: これまで作業の外に置いていた基準取りのスクリプトを、リポジトリに入れる。`compromise` コマンドの出力も対象に加える (いまは `verify` を通してしか取っていない)
- [x] 見える結果: `scripts/snap.sh OUT` が、全サンプル、全コマンド、両方の基底、import と drift の出力と終了コードを `OUT` に書く
- [x] 検証: 同じ commit で 2 回取った基準が `cmp` で一致する。`lake build` が通る (884 ファイル、`3c7ef21` の次の commit で確かめた)

### FD 主要な機能の意味論の文書

- [x] 依存: なし
- [x] ファイル: `docs/formal.md`
- [x] 変更: 構造関数、稼働率、カットセットと `tolerates`、縮退のレベル、`impact`、停止の頻度、時相性質、RTO、RPO、破損と保持期間、ネットワークの経路、侵害耐性の最小集合について、それぞれを次の 4 項目で書く
  - モデルの上の数式による定義
  - 計算の手順と、その正しさが頼る性質
  - 実装の場所 (`file:line`)
  - 独立した確かめ (試作、照合、性質テスト、Lean の定理) と、まだ証明していないこと
- [x] 見える結果: 機能ごとに、何を証明済みで何が未証明かを 1 か所で読める
- [x] 検証: 各定義を実装と照らす。食い違いを見つけたら、文書を合わせず、不具合として[後続の課題](#後続の課題)に入れる。dagayn で依存の宣言とリンクが解決する
- [x] 結果: 食い違いは 6 件 ([formal.md の食い違い](./formal.md#食い違い))。新しい不具合は停止の頻度の数え方の 1 件で、FO で直す。依存の宣言とリンクの 52 件が解決する。`file:line` は `fcfc5a3` のもので、F1 の後の `compromise.rs` の列挙の箇所は古い。F2 のマージのときに直す

### FB RTO の経路の説明が止まらない不具合を直す

- [x] 依存: なし
- [x] ファイル: `crates/infracle-core/src/recovery.rs`, `crates/infracle-core/tests/`
- [x] 不具合: 部品が守るロールへ、バックアップの hard な依存がたどり着き、そのロールのメンバーの時間が同じになると、`Solver::path` (recovery.rs:371) が S → R0 → C2 → B0 → R0 → … を回り続け、メモリーを使い切る。時間そのもの (`solve` の答え) は正しい。`verify` の `meetsRto` が答えを返さない。再現するモデルは[前提の確かめ](#前提の確かめ)にある
- [x] 変更: 原因は、`solve` が復元の下で「復元を待つメンバーは戻らない」とした文脈を、経路をたどるときに失っていたこと。経路も同じ文脈でたどるようにした。あわせて、k-of-n のロールで同じ時刻に戻るメンバーは連鎖の短いほうを選ぶ (ノードの入力とフェイルオーバーと同じ規則)。説明は `repair of C4 via R0` になる
- [x] 見える結果: 再現モデルの `verify` が答えを返す
- [x] 検証 (単体): 再現テストが直す前に落ち、直したあとに通る。RTO の照合テストと試作との照合が通る
- [x] 検証 (実物): F0 の基準と、全ファイルが `cmp` で一致する (既存のサンプルはこの形を持たない)

### F1 最小集合の列挙を 1 つにする

- [x] 依存: F0
- [x] ファイル: `crates/infracle-core/src/minimal.rs`, `analysis.rs`, `compromise.rs`, `lib.rs`
- [x] 変更: `cut_sets` (analysis.rs) と `minimal_sets` (compromise.rs) が別々に持つ、大きさの順に数え、見つけた集合の上位集合を飛ばす手順を、`minimal_sets(candidates, k, pred)` の 1 つにする。順序を保つ。候補は名前の順、集合は大きさの順に並べ、空集合が条件を満たすときはそれだけを返す
- [x] 見える結果: 同じ手順のコードが 1 か所になる
- [x] 検証 (単体): `cargo test --workspace`、clippy、fmt
- [x] 検証 (実物): F0 の基準と、全ファイルが `cmp` で一致する
- [x] 検証 (性能): 尺度は `cuts` と `compromise` の実行時間。測る対象は、候補のいちばん多いサンプルで、各 20 回の中央値。先に trunk で測る。trunk より 20% 以上遅くなれば失敗とする。結果: `cuts` 3.06 ms → 3.03 ms、`compromise` 2.82 ms → 2.85 ms (中央値)。起動とモデルの読み込みが大半で、列挙の差は測れない大きさのサンプルしかない

### F2 最小集合の列挙と閉包の単調性の証明

- [x] 依存: F1
- [x] ファイル: `proofs/lean/Infracle/Minimal.lean`, `proofs/lean/Infracle/Reach.lean`, `CheckAxioms.lean`, `axioms.txt`, `README.md`, `crates/infracle-core/tests/`
- [x] 変更: 次の 3 つを証明する
  1. 有限の候補の列 C と、上に閉じた述語 P について、F1 と同じ手順は、大きさ k 以下の P を満たす極小の集合をちょうど返す。系: 大きさ n 以下の集合が結果にないことは、大きさ n 以下で P を満たす集合がないことと同値である。これが `tolerates` と `resistsCompromise` の `met` の根拠になる
  2. 頂点を絞った到達は、許す頂点の集合について単調である。侵害の閉包は、乗っ取りを許す部品の集合について単調である。中継 (`keepsSource`、`passthrough`) を含める
  3. 2 から、候補を「すべてを許したときの閉包に現れる部品」に絞っても、極小の集合を失わない
- [x] 橋: Rust の `minimal_sets` は Lean の手順と同じ形にする。加えて、ランダムな上に閉じた述語で、Rust の結果を総当たりと照らす性質テストを入れる
- [x] 検証: `lake build` の終了コード 0。`sorry` と `axiom` の宣言がない。新しい定理を `CheckAxioms.lean` と `axioms.txt` に足す。性質テストが通る。Mathlib は使わない
- [x] 前提の確かめ: 閉包の単調性と、候補の絞り込みで集合を失わないことを、作業前にランダムなモデルで確かめる (下の[前提の確かめ](#前提の確かめ))
- [x] 結果: `Minimal.lean` と `Reach.lean` (約 790 行)。主定理は `mem_minimalSets`、`exists_small_iff`、`pred_iff_covered`、`Game.reach_mono`、`Game.minimal_owned_in_closure_all`、`Game.breaks_restrict`。列挙の正しさは述語の単調性を仮定せずに成り立つ。公理は `propext` と `Quot.sound` だけ。Rust の閉包が `allowed` を `Owned` に入るときだけ読むことは、コードを読んで確かめた

### F3 `Failover` の k をゲートに持たせる

- [x] 依存: F0 (F1 のあとにマージ)
- [x] ファイル: `crates/infracle-core/src/circuit.rs`, `bdd.rs`, `temporal/`, `proofs/lean/Infracle/Circuit.lean`
- [x] 変更: いまの `Gate::Failover` は、静的な読みの k を別の表 `needs[role]` から引く。k をゲートに持たせ、静的な回路では `AtLeast` と同じに読む。ロールの id は、`RoleOverride` と時相の探索器のために残す。Lean の `Gate` も同じ形にし、静的な読みが `atLeast k 0` であることを定理にする
- [x] 見える結果: 静的な回路が、Lean の `Circuit` とゲートごとに対応する
- [x] 検証 (単体): `cargo test --workspace`、`lake build`
- [x] 検証 (実物): F0 の基準と、全ファイルが `cmp` で一致する
- [x] 結果: `Gate::Failover { role, k, members, primary }`。`Circuit.needs` を消し、BDD は `AtLeast` と同じ腕で読む。Lean の `Gate.failover_static` が、静的な構造関数とレベルが `atLeast k 0` と同じであることを示す (公理は `propext` だけ)。出力の 910 ファイルは基準と一致

### F4 RTO の単調性と判定の正しさの証明

- [x] 依存: F0, FB
- [x] ファイル: `proofs/lean/Infracle/Recovery.lean`, `CheckAxioms.lean`, `axioms.txt`, `README.md`, `crates/infracle-core/tests/`
- [x] 変更: `recovery.rs` の `solve` の表 ([rto.md](./rto.md) の表と同じ) を Lean の時間の評価として定義し、次を証明する
  1. 時間は、各事象の修理時間と各部品の復元時間について単調である。「自分を待つ復元は到達しない (Never)」という切り方を含める
  2. `judge` の判定は正しい。上限のない入力を Never にした評価が目標以下なら、どの値でも目標以下である (met)。0 にした評価が目標を超えるなら、どの値でも超える (unmet)
- [x] 橋: Rust の `solve` と Lean の定義は、表の行ごとに対応させる。加えて、作業前の確かめで書いた単調性のテストを、ランダムなモデルの常設のテストにする。作業前の確かめで試していないネットワーク、リンク、フローを生成器に足す
- [x] 検証: `lake build` の終了コード 0。`sorry` がない。`CheckAxioms` と `axioms.txt` に足す。常設のテストが通る
- [x] 前提の確かめ: 単調性を、作業前にランダムなモデルで確かめる (下の[前提の確かめ](#前提の確かめ))
- [x] 結果: `Infracle/Recovery.lean`。主定理は `Model.time_mono`、`Model.solve_mono`、`Model.sandwich`、`judge_met_sound`、`judge_unmet_sound`、`judge_waiting_undecided`、`Model.late_mono`、`Net.time_le_iff_up`。公理は `propext` と `Quot.sound` だけ。常設のテストは 210 モデル (うち 120 が接続を含む) で反例なし。`needs: 0` は検査が `InvalidClause` で弾くことを確かめた

### FO 停止の頻度で、切り替えの回数を正しく数える

<!-- derived-from ./formal.md#食い違い -->

- [x] 依存: FD
- [x] ファイル: `crates/infracle-core/src/analysis.rs`, `docs/outage.md`, `docs/metrics.md`, `prototype/`
- [x] 不具合: 切り替えの項は、事象の頻度を `1 / mtbf` で数える (`fcfc5a3` の analysis.rs 446 行の `rate`)。構造の項は、事象は稼働しているときにしか壊れないとして `1 / (mtbf + mttr)` を使う。プライマリ `P` とスタンバイ `S` がどちらも `mtbf: 100h, mttr: 100h` のモデルで、`avail` は `switchover 87.60/y` を出す。`P` は年に 43.8 回しか壊れられない。`S` の故障中に `P` が壊れる遷移は構造の項にも入るので、二重に数えている。SLO の判定の切り替えの項 (`U_sw`) も同じ数え方をする。`fcfc5a3` 以降の main で再現した
- [x] 変更: 切り替えの回数を「サービスが動いていて、1 つの事象の故障でプライマリが止まり、サービスは止まらない遷移の頻度」と定め、構造の項と同じ遷移の頻度の考え方で数える。直し方は試作で、時間を刻むシミュレーションと照らして決める
- [x] 見える結果: 例のモデルの切り替えの回数が年 21.9 回になる
- [x] 検証: 時間を刻むシミュレーション (または遷移の数え上げ) とランダムなモデルで照らす。基準との比較で、変わるのは切り替えを持つモデルの `avail`、`verify`、`impact` の切り替えの行と、それに頼る判定だけであることを確かめ、変わったファイルを一覧にする
- [x] 結果: 切り替えの回数は `f_r = Σ_e w_e · Pr[プライマリが e で止まり、サービスは止まらない]` (`w_e = p_e / mtbf_e`)。例のモデルは年 87.60 回から 21.90 回になった。試作は全状態の遷移の数え上げと 300 モデルで有理数として一致し、シミュレーションとも合う。事象の組でプライマリが止まる切り替えも数えるようになった (1-of-2 に依存するモデルで、年 1.00 回から 44.54 回)。出力は 24 ファイル (切り替えを持つ 7 サンプルの `outages:` の行と、`--basis sla` の切り替えの項が `not decided` になる行) が変わり、判定と終了コードは変わらない。残る近似: 冗長なゲートの先のフェイルオーバーロールでは、サービスに効かない切り替えも数える。`U_sw` を多めに見積もる側の近似

### F5 `resolve.rs` をパスごとのファイルに分ける

- [x] 依存: F0
- [x] ファイル: `crates/infracle-core/src/resolve.rs` → `crates/infracle-core/src/resolve/`
- [x] 変更: 2,899 行を 7 つのパス (モジュール、型、宣言、項目の読み取り、関係、検査、性質) に分けて 1 ファイルずつにする。経路の計算 (`finish_networks`) は、解決のあとの独立したパスにする。関数の中身は変えない
- [x] 見える結果: 1 ファイルが 1 つのパスだけを持つ。いちばん大きいのは `relations.rs` の 543 行。経路の計算は `routing.rs` に移したが、診断の順を変えないため呼ぶ位置は変えていない。`relations.rs` は経路の項目の読み取りも持つので、次に分けられる
- [x] 検証 (単体): `cargo test --workspace`、clippy、fmt
- [x] 検証 (実物): F0 の基準と、全ファイルが `cmp` で一致する。診断の行と列も一致する

### 前提の確かめ

計画を書く前に、推測にとどまっていた前提を実物で確かめました。

| 前提 | 確かめ方 | 結果 |
|---|---|---|
| `lake build` が手元で通る | main (`3c7ef21`) でビルドする | 通る。`sorry` なし。ツールチェーンは PATH にない |
| 最小集合を数える手順が 2 か所にある | `analysis.rs` の `cut_sets` と `compromise.rs` の `minimal_sets` を読む | ある |
| `Failover` の静的な k が別の表から来る | `circuit.rs` の `Gate` と `eval` を読む | 来る (`needs[role]`) |
| RTO が入力について単調である | ランダムな 400 モデルと、復元が循環する手書きの 3 モデルで、各入力を上げて比べる (872,463 回)。`judge` の挟み込みも 73,600 標本で確かめる | 成り立つ。反例 0。ただし、ネットワーク、リンク、フローを含むモデルは試していない |
| 侵害の閉包が許す部品について単調である | ランダムな 1,200 モデル (中継、`keepsSource`、`passthrough`、中継の連鎖を含む) で、包含する組を 72,000 組と 1 部品の追加を 168,675 回試す。最小集合を総当たりと 2,408 回照らす | 成り立つ。反例 0。ただし、2 台以上の最小集合は 41 件しか出ていない |

RTO の確かめの途中で、答えを返さない不具合が見つかりました (FB)。次のモデルの `verify` は、main (`3c7ef21`) で 10 秒たっても終わりません。`B0` の `requires: [R0]` を外すと、すぐに `met` を返します。

```text
const Reg: Region = { label: "r" }
const Z: Zone = { label: "z", in: Reg }
const C2: Component = { label: "c", type: "vm", maxRepair: 20s, in: Z, fulfils: [R0, R3] }
const C3: Component = { label: "c", type: "vm", in: Z, fulfils: [primary(R3)] }
const C4: Component = { label: "c", type: "vm", maxRepair: 1h, in: Z, fulfils: [R0] }
const B0: Component = { label: "b", type: "s3", maxRestore: 0s, backupInterval: 3h, retention: 7h, requires: [R0], in: Z, backsUp: R3 }
const R0: Role = { label: "r", needs: 1 }
const R3: Role = { label: "r", needs: 1, mode: "failover", switchover: 1m, replication: "none" }
const S: Service = { label: "s", requires: [R0], rto: 2h }
const Corrupt: Scenario = { label: "c", maxDetection: 0s, corrupts: [R3], fails: [C2, C4] }
meetsRto(S, Corrupt)
```

## 後続の課題

P1 と P3 の実装で見つかった課題です。段階を割り当てるまでここに置きます。

- `bounds:` 行が、コマンドが実際に使う上限だけを示していない。
- P3 の遷移系の到達可能グラフには閉路がなく、反例のループは常に空になる。公平な成分と自己検査のループの検査は、合成した系でだけ動く。再修理や再故障のように閉路を作る動作を足すときは、実モデルで確かめる。
