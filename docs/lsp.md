# 言語サーバー

<!-- constrained-by ./import.md#実装の形 -->
<!-- constrained-by ./language-reference.md -->

この文書は、`.infra` の言語サーバー (LSP) の最初の段を定めます。目的は、`infracle check` が出す静的検査の診断を、書いている最中にエディタで見られるようにすることです。あわせて、宣言への移動と、型の既定値を畳み込んだ値の表示を足します。既定値は `interface` の中にあり、`const` の行を読んでも `sla` や `mttr` の値は見えません。

## 範囲

最初の段に入れるものです。

| 機能 | LSP の要求 | 中身 |
|---|---|---|
| 診断 | `textDocument/publishDiagnostics` | `check` と同じ診断。エラーと警告の区別も同じ |
| 定義へ移動 | `textDocument/definition` | 宣言、`interface`、`import` した名前の宣言へ |
| 参照の一覧 | `textDocument/references` | 名前を使っているすべての位置 |
| hover | `textDocument/hover` | `const` は型と、既定値を畳み込んだ項目の値と出どころ。型の名前は項目、既定値、制約、`source` と `asOf` |
| アウトライン | `textDocument/documentSymbol` | ファイルの `interface` と `const` |

入れないものと理由です。

- **分析の結果 (`verify`、`avail` など):** BDD の計算はモデルの大きさに応じて重くなり、上限に当たると `not decided` になります。打鍵ごとには走らせません。コマンドとして呼ぶ形は、次の段で決めます。
- **補完と名前の変更:** 補完は、書きかけの (構文として壊れた) 行の文脈を読む必要があります。名前の変更は、参照の一覧が正しいことを確かめてから足します。どちらも次の段です。

## モデルの範囲

開いたファイルがどのモデルに属するかを、次の規則で決めます。

- ファイルのあるディレクトリから上へたどり、`MODEL` という名前のファイルがある最初のディレクトリがあれば、そのディレクトリがモデルです。CLI にそのディレクトリを渡したときと同じファイルを読みます。
- なければ、ファイル 1 つがモデルです。
- ライブラリ ([import.md](./import.md#ライブラリとモデルのメンバー)) を開いたときは、上の 2 つより先にこの規則が当たります。`MODEL` のあるディレクトリの下にあっても、ライブラリ 1 つを解決します。CLI にライブラリを渡したときと同じです。

`MODEL` は、今はサンプルとテストだけが使う印です。この段で、言語サーバーと `scripts/snap.sh` が共通に読む印として [cli-reference.md](./cli-reference.md) に書きます。CLI の動作は変えません。

この規則には弱点が 1 つあります。`infracle check dir` は `MODEL` がなくてもディレクトリを 1 つのモデルとして読みます。ところが言語サーバーは、`MODEL` のないディレクトリのファイルを 1 つずつ解決するので、別のファイルの名前を `UnknownReference` と報告します。ディレクトリを 1 つのモデルとして書く人は `MODEL` を置く、という約束を前提にしています。これは、あとで覆せる既定の選択です。

## 読み手

`resolve::load_reading` が受ける読み手 (`Reader`、[import.md](./import.md#実装の形)) に、開いているバッファを優先し、なければディスクを読むものを渡します。保存していない変更も、ほかのファイルの診断に反映されます。

- 同期は全文 (`TextDocumentSyncKind::Full`) です。変更のたびに、開いている文書が属するすべてのモデルを解決し直します。変更した文書のモデルだけでは足りません。ライブラリを書き換えると、それを `import` する開いたモデルの診断も変わるからです。解決は構文解析と名前の解決と型の検査だけで、分析はしません。サンプルの中で最も大きいモデルでかかる時間を測り、文書に書きます。
- 解決し直したら、モデルのすべてのファイルの診断を送り直します。直った診断は空の一覧を送って消します。

## 参照の索引

定義への移動、参照の一覧、hover は、1 つの表から答えます。

```text
Model.refs: Vec<Ref>
Ref { at: Span, to: Target }          // 名前を書いた位置と、指す先
Target = Decl(Span)                   // const の宣言の名前の位置
       | Type { module: Option<..>, span: Span }   // interface の名前の位置。組み込みモジュールか、ライブラリか、モデルか
```

- resolver が名前を引く中心は 2 つです。宣言の名前は `Resolver.node` (`resolve/args.rs`) が `Model::lookup` で引き、型の名前は `Resolver.find_type` (`resolve/types.rs`) が引きます。この 2 つと、`import` の名前を登録する箇所 (`resolve/modules.rs`) で、解決できたときに `Ref` を 1 つ足します。解決できなかった名前は、今までどおり診断になり、表には入りません。
- 記録の漏れは、黙って起きます。そこで、すべてのサンプルについて「参照の位置にある識別子は、`Ref` を持つか、診断を持つかのどちらか」をテストで確かめます。
- 宣言そのものの位置も `Ref` (指す先が自分) として入れます。宣言の名前の上で参照の一覧を求められるようにするためです。
- 組み込みモジュールの `interface` は、ディスク上のファイルがありません。定義への移動は何も返さず、hover で `interface` の本文を見せます。
- 参照の一覧が見るのは、言語サーバーが解決したモデルだけです。ライブラリの型の参照を求めても、開いていないモデルの中の参照は出ません。
- hover の既定値の出どころは、型の表にすでにある `FieldDefault.origin` (既定値を書いた `interface` の名前) から出します。

## パス

クライアントは文書を `file://` の絶対 URI で渡します。言語サーバーは URI を絶対パスに直し、`.` と `..` を文字列のまま畳んだものを、読み手のキーとソースの名前に使います。診断を送るときは、このパスを URI に戻します。CLI は利用者が渡したパスの形を保ちます ([import.md](./import.md#書き方))。言語サーバーのパスは絶対パスなので、出力ファイルの比較には使いません。

## 位置の単位

LSP の位置は、既定で UTF-16 の符号単位で数えます。`.infra` の文字列には日本語を書くので、バイト位置をそのまま送ると、日本語より後ろの位置がずれます。

- 初期化のとき、クライアントが `positionEncoding` に `utf-8` を挙げていれば `utf-8` を選びます。なければ UTF-16 で数えます。
- 変換は 1 つの関数にまとめ、日本語を含む行でテストします。

## 実装の形

- 新しい crate `crates/infracle-lsp` に置きます。依存は `lsp-server` と `lsp-types` (同期の実装で、非同期の実行環境を持ち込みません) です。
- 起動は `infracle lsp` (標準入出力) です。実行ファイルを 1 つのままにします。
- 言語サーバーは解決の結果を読むだけで、検査の規則を持ちません。今の `infracle check` は、`load` の診断に、`Checked::new` (中で `check::check`) の診断と、侵害の警告 (`Unguarded` など) を CLI の中 (`crates/infracle-cli/src/main.rs`) で足しています。この組み合わせを core の 1 つの関数に移し、`check` と言語サーバーの両方がそれを呼びます。こうすると、2 つの診断は食い違いません。

## 確かめ方

- **診断の一致:** すべてのサンプルについて、言語サーバーが送る診断の集合 (コード、位置、メッセージ) が、`infracle check` の出力と一致します。
- **統合テスト:** テストから `infracle lsp` を起動し、JSON-RPC で `initialize`、`didOpen`、`didChange`、`definition`、`references`、`hover` を送って答えを確かめます。日本語の文字列より後ろの位置を、UTF-16 と UTF-8 の両方で確かめます。ライブラリの名前から、ライブラリの宣言へ移動できることも確かめます。開いたライブラリを書き換えると、それを `import` する開いたモデルの診断が送り直されることも確かめます。
- **実物のクライアント:** Neovim を headless で起動し、`vim.lsp.start` でつないで、診断と定義への移動が返ることを確かめます。手順を `docs/lsp.md` に残します。
- **既存の出力:** 作業前の出力ファイルが 1 バイトも変わりません。`Model.refs` を足しても、分析の出力は変わらないはずです。

## 依存

[P12](./roadmap.md#p12-利用者モジュールの-import) のあとに実装します。読み手を引数で受ける `resolve::load_reading` と、ライブラリの解決を使うからです。

## 実装の状態

実装済みです (最初の段)。

- **診断の組み立て:** `check::diagnose(model, diags)` (`crates/infracle-core/src/check.rs`) が、`load_reading` の診断、`Checked::new` の診断、エラーがないときの侵害の警告 (`Unguarded` など) を 1 つにします。`infracle check` と言語サーバーが呼びます。`check` の出力は変わらず、`scripts/snap.sh` の 1040 ファイルは作業前と 1 バイトも違いません。
- **参照の索引:** `Model.refs: Vec<Ref>` です。`Ref { at: Span, to: RefTarget }`、`RefTarget = Decl(Span) | Type { key, span: Option<Span> }` です。`Type` の `key` は型の表のキー (`Model.registry` で引く。組み込みの型は `span` が `None`) で、組み込みモジュールの `interface` かどうかは、`span` のあるファイルのパス (`<builtin>/aws.infra`) で分かります。記録する場所は、`Resolver.node`、`Resolver.find_type`、`import` した名前の登録 (`bind_imports`)、`const` の型の注釈 (`build_const`)、宣言の名前 (自分を指す) です。名前を使う位置の識別子がすべて `Ref` か診断を持つことは `crates/infracle-core/tests/refs.rs` が全サンプルで確かめます (経路表の `default` は名前ではないので除きます)。
- **範囲の規則:** ライブラリ (`export interface` を持つ。開いているバッファの中身で判定)、次に `MODEL` のある最も近い祖先ディレクトリ、なければファイル 1 つ、の順です。ディレクトリのモデルは、ディスクの `.infra` ファイルと、そのディレクトリの下で開いている (ディスクにまだない) バッファを読みます。読み手は、開いているバッファを先に、なければディスクです。
- **診断を送る先:** 変更のたびに、開いた文書のあるモデルをすべて解決し直し、そのモデルのファイルの診断を送ります。開いているファイルには、空でも毎回送ります。前に診断があって今はないファイルには空の一覧を送ります。開いているファイルは、そのファイルの範囲のモデルだけが送ります。たとえば、開いたライブラリの診断は、それを `import` するモデルの解決からは送らず、ライブラリ 1 つのモデルが送ります。
- **位置:** `crates/infracle-lsp/src/position.rs` の `LineIndex` が、バイト位置と LSP の位置の変換を 1 か所でします。初期化のとき、クライアントが `utf-8` を挙げていれば `utf-8`、なければ UTF-16 を選びます。日本語と絵文字を含む行を、両方の単位でテストしています。URI とパスの変換は `paths.rs` です (`.` と `..` を文字列で畳み、日本語や空白はパーセントエンコードします)。
- **答え:** 定義への移動、参照の一覧 (`includeDeclaration` に従う)、hover、アウトラインです。hover は `const` なら、書いた項目に、型の既定値と `interface` が固定する値を畳み込み、畳み込んだ項目に `// from <interface>` で出どころを付けます。型の名前なら、`extends`、既定値、制約 (継承したものは出どころ付き) を見せ、組み込みモジュールの `interface` では、その本文も付けます。組み込みモジュールの `interface` の定義は何も返しません。参照の一覧は、組み込みモジュールの本文の中の位置を返しません。
- **入れていないもの:** 保存と、ディスク上のファイルの変更の通知 (`didSave`、`workspace/didChangeWatchedFiles`) は読みません。開いていないファイルの変更は、次に何かの文書が変わったときに反映されます。補完、名前の変更、分析の結果は、範囲のとおり次の段です。

### 解決の時間

サンプルの中で最も大きいモデルは `samples/terraform-gcp-secure` (2 ファイル、9268 バイト) です。リリースビルドで、`scripts/lsp-resolve-time.py samples/terraform-gcp-secure 100` が、開いたファイルへ全文の `didChange` を 100 回送り、各回に続けて送る要求の答えが返るまでを測ります。サーバーは順に処理するので、この間に解決と診断の送信が終わっています。結果は、最小 0.45 ミリ秒、中央値 0.61 ミリ秒、最大 1.89 ミリ秒でした (2026-12-05、Apple のノート機)。パイプの往復を含むので、解決だけの時間の上限です。ほかに `samples/library` (4 ファイル) は中央値 0.84 ミリ秒、`samples/network` (3 ファイルが 3 つのモデル、14040 バイト) は 0.60 ミリ秒です。打鍵ごとに解決し直しても足ります。

### 確かめた手順

- **診断の一致:** `crates/infracle-cli/tests/lsp.rs` の `the_server_publishes_what_check_prints_for_every_sample_model` が、`scripts/snap.sh` と同じ対象 (39 モデル) について、サーバーが送った診断 (ファイル、行、桁、重さ、コード、メッセージ) と `infracle check` の出力を比べます。
- **統合テスト:** 同じファイルのほかのテストが `infracle lsp` を起動し、`initialize` の位置の単位の選択、`didOpen`、`didChange`、`didClose`、`definition` (モデルから `samples/library/lib` のライブラリへ)、`references`、`hover`、`documentSymbol`、日本語の後ろの位置 (UTF-16 と UTF-8)、開いたライブラリの編集による開いたモデルの診断の送り直し、`MODEL` の有無を確かめます。
- **Neovim:** `nvim` 0.12 を headless で起動します。リポジトリのルートで、`cargo build --release` のあと次を走らせます。

  ```text
  nvim --headless -u NONE -l scripts/nvim-lsp-check.lua
  ```

  スクリプトは `vim.lsp.start` で `target/release/infracle lsp` につなぎ (別のバイナリは環境変数 `INFRACLE`)、保存していない誤りの診断が `vim.diagnostic` に出て、直すと消えること、`samples/library/shop.infra` の `WebVm` の定義が `samples/library/lib/web.infra` に返ることを確かめ、すべて通れば終了コード 0 です。Neovim は `utf-8` を挙げるので、この実行は `utf-8` の位置で動きます。
