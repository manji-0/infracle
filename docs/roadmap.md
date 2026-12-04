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

P1 と P2 は互いに独立で、並行して進めます。P3 と P4 は P1 の上に積みます。

## 共通の形

<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->

すべての検査は 1 つの `Circuit` を読みます。`Circuit` は、モデルから作るゲートの有向非巡回グラフです。

```rust
pub enum Gate {
	Event(EventId),                          // 基本事象が稼働している
	And(Vec<GateId>),
	AtLeast { k: u32, of: Vec<GateId> },     // k-of-n
	Failover { role: RoleId, members: Vec<GateId>, primary: usize },
}
```

- 静的な検査 (稼働率、カットセット、`survives`、`tolerates`) は、`Failover` を `AtLeast { k: needs }` として読みます。
- P3 の探索器は、`Failover` をロールの状態 (現用系、切替中か) から読みます。こうすると、静的な検査と時相の検査が同じ回路を共有します。
- `Circuit` は基底 (`estimate` または `sla`) と soft 依存の扱い (hard のみ、または soft も hard とみなす) の組ごとに 1 つ作ります。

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

- [ ] 依存: P1 と P2 のマージ
- [ ] 設計: [degraded.md](./degraded.md)
- [ ] 変更: P2 で証明した 3 値レベルを `Circuit` の評価に入れる。`survives` の degraded 判定を、soft 依存の 2 回評価からレベル評価に置き換える
- [ ] 検証: P2 の性質 3 と 4 を、ランダムなモデルに対するプロパティテストで Rust 側でも確かめる

## P5 図と LSP

- [ ] 依存: P1 のマージ
- [x] 設計 (構成図): [diagram.md](./diagram.md)
- [ ] 設計 (言語サーバー): 未設計
- [x] 変更 (構成図): `infracle diagram`。`crates/infracle-emit/`
- [ ] 変更 (言語サーバー)
- [x] 検証 (構成図): 図のスナップショットテスト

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

## 後続の課題

P1 と P3 の実装で見つかった課題です。段階を割り当てるまでここに置きます。

- `import` が解決するのは組み込みモジュール (`aws`、`gcp`) だけで、利用者のファイルは読めない。ディレクトリを読み込むと、同じ id を宣言する複数のファイル (`samples/checkout/`、`samples/failover/`) が `DuplicateDeclaration` になる。モジュール単位の名前空間と、利用者モジュールの `import` を入れる。
- `bounds:` 行が、コマンドが実際に使う上限だけを示していない。
- 最小カットセットを組み合わせの列挙で求めているので、`C(n, k)` で遅くなる。BDD から直接取り出す。
- P4 で、`Gate::Failover` のレベルを定義する。P2 の証明は `Failover` を扱っていない。
- P3 の遷移系の到達可能グラフには閉路がなく、反例のループは常に空になる。公平な成分と自己検査のループの検査は、合成した系でだけ動く。再修理や再故障のように閉路を作る動作を足すときは、実モデルで確かめる。
