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

## 2 段目: 補完、名前の変更、ディスクの変更

<!-- constrained-by #参照の索引 -->

### ディスクの変更

- クライアントが動的登録を許すとき、`workspace/didChangeWatchedFiles` を `**/*.infra` と `**/MODEL` に登録します。通知を受けたら、読み手のディスクの側の写しを捨て、開いた文書のあるモデルをすべて解決し直します。`MODEL` が増えたり消えたりすると、開いたファイルの範囲も変わります。
- 動的登録を許さないクライアントでは、今までどおり次の文書の変更で反映します。
- `didSave` は読みません。保存の前に、中身は `didChange` で届いているからです。

### 補完

書きかけの行は構文として壊れているので、補完は今の本文を解決し直しません。カーソルの前の字句を後ろへ読んで文脈を決め、候補は**最後に解決できたモデル** (その文書の範囲の、直近の解決の結果) から出します。

| 文脈 | 例 (`|` がカーソル) | 候補 |
|---|---|---|
| 型注釈 | `const X: |` | 範囲の `interface`、`import` した名前、組み込みの種類 (`Component`、`Role` など) |
| 項目の名前 | `const X: Vm = { label: "x", |` | その型の根の種類が持てる項目のうち、まだ書いていないもの。必須の項目を先に並べ、型の既定値があれば詳細に出す |
| 関係の項目の値 | `in: |`、`fulfils: [A, |`、`requires: [|` | 範囲の宣言のうち、その項目が受ける種類のもの (`in` なら障害ドメイン、`fulfils` ならロール)。型がその項目を `in: Zone` のように型で縛っていれば、その型とその子の型の宣言だけ。検査の `TypeMismatch` と同じ判定 (`Registry::is_a`) を使う |
| `import` の名前 | `import { | } from "aws"` | そのモジュールが `export` する名前のうち、まだ取り込んでいないもの |
| `import` のパス | `from "./|` | `import` を書いたファイルからの相対パスにある `.infra` ファイルとディレクトリ。ライブラリだけを出す |

- 項目が受ける種類は、resolver が型の検査に使う表と同じものから引きます。補完のために別の表を書くと、検査と食い違うからです。
- 文脈がどれにも当たらないときは、空の一覧を返します。推測で全部の名前を出すことはしません。

### 名前の変更

- `textDocument/prepareRename` と `textDocument/rename` に答えます。参照の索引から、宣言と、それを指すすべての位置を書き換えます。
- 組み込みの種類と、組み込みモジュールの名前は変更できません (`prepareRename` が誤りを返します)。
- 新しい名前は識別子の規則に合う必要があります。書き換えたあとの本文で範囲のモデルを解決し直し、診断が増えるなら書き換えを返さずに誤りを返します。名前の重なり (`DuplicateDeclaration`、`NameOverlap`) も、ここで見つかります。
- **ライブラリの名前:** ライブラリが `export` する名前は、開いていないモデルからも `import` されています。そこで、ライブラリの名前の参照の一覧と変更では、ワークスペースのフォルダーの下のすべてのモデル (`MODEL` のあるディレクトリと、そのほかの `.infra` ファイル) を解決し、そのライブラリを `import` するものを含めます。最初の段で書いた「参照の一覧が見るのは、言語サーバーが解決したモデルだけ」という制限は、ライブラリの名前についてはこれで外れます。
- `import { A }` の `A` はライブラリの宣言を指すので、取り込む側も同じ名前に書き換えます (別名の構文はありません)。

### 確かめ方 (2 段目)

- **補完:** 表の各文脈について、統合テストで候補の集合を確かめます。項目の名前は、根の種類ごとに 1 つずつ確かめます。
- **名前の変更:** モデルの中の名前、ライブラリの名前 (開いていないモデルが `import` しているもの)、重なる名前 (拒む)、組み込みの名前 (拒む) を確かめます。すべてのサンプルのすべての宣言について、元の名前に接尾辞を付けた名前へ変更し、次の 2 つを確かめます。書き換えたあとの `infracle check` の出力が、新しい名前を元の名前に戻し、桁の位置を除くと、元の出力と一致すること。逆向きの変更で、元の本文に 1 バイトも違わず戻ること。
- **ディスクの変更:** 開いていないファイルをディスク上で書き換え、通知を送ると、開いたモデルの診断が変わることを確かめます。
- **Neovim:** 確認スクリプトに、補完と名前の変更を足します。
- **既存の出力:** 作業前の出力ファイルが 1 バイトも変わりません。

## 依存

[P12](./roadmap.md#p12-利用者モジュールの-import) のあとに実装します。読み手を引数で受ける `resolve::load_reading` と、ライブラリの解決を使うからです。

## 実装の状態

実装済みです (最初の段と 2 段目)。

- **診断の組み立て:** `check::diagnose(model, diags)` (`crates/infracle-core/src/check.rs`) が、`load_reading` の診断、`Checked::new` の診断、エラーがないときの侵害の警告 (`Unguarded` など) を 1 つにします。`infracle check` と言語サーバーが呼びます。`check` の出力は変わらず、`scripts/snap.sh` の 1040 ファイルは作業前と 1 バイトも違いません。
- **参照の索引:** `Model.refs: Vec<Ref>` です。`Ref { at: Span, to: RefTarget }`、`RefTarget = Decl(Span) | Type { key, span: Option<Span> }` です。`Type` の `key` は型の表のキー (`Model.registry` で引く。組み込みの型は `span` が `None`) で、組み込みモジュールの `interface` かどうかは、`span` のあるファイルのパス (`<builtin>/aws.infra`) で分かります。記録する場所は、`Resolver.node`、`Resolver.find_type`、`import` した名前の登録 (`bind_imports`)、`const` の型の注釈 (`build_const`)、宣言の名前 (自分を指す) です。名前を使う位置の識別子がすべて `Ref` か診断を持つことは `crates/infracle-core/tests/refs.rs` が全サンプルで確かめます (経路表の `default` は名前ではないので除きます)。
- **範囲の規則:** ライブラリ (`export interface` を持つ。開いているバッファの中身で判定)、次に `MODEL` のある最も近い祖先ディレクトリ、なければファイル 1 つ、の順です。ディレクトリのモデルは、ディスクの `.infra` ファイルと、そのディレクトリの下で開いている (ディスクにまだない) バッファを読みます。読み手は、開いているバッファを先に、なければディスクです。
- **診断を送る先:** 変更のたびに、開いた文書のあるモデルをすべて解決し直し、そのモデルのファイルの診断を送ります。開いているファイルには、空でも毎回送ります。前に診断があって今はないファイルには空の一覧を送ります。開いているファイルは、そのファイルの範囲のモデルだけが送ります。たとえば、開いたライブラリの診断は、それを `import` するモデルの解決からは送らず、ライブラリ 1 つのモデルが送ります。
- **位置:** `crates/infracle-lsp/src/position.rs` の `LineIndex` が、バイト位置と LSP の位置の変換を 1 か所でします。初期化のとき、クライアントが `utf-8` を挙げていれば `utf-8`、なければ UTF-16 を選びます。日本語と絵文字を含む行を、両方の単位でテストしています。URI とパスの変換は `paths.rs` です (`.` と `..` を文字列で畳み、日本語や空白はパーセントエンコードします)。
- **答え:** 定義への移動、参照の一覧 (`includeDeclaration` に従う)、hover、アウトラインです。hover は `const` なら、書いた項目に、型の既定値と `interface` が固定する値を畳み込み、畳み込んだ項目に `// from <interface>` で出どころを付けます。型の名前なら、`extends`、既定値、制約 (継承したものは出どころ付き) を見せ、組み込みモジュールの `interface` では、その本文も付けます。組み込みモジュールの `interface` の定義は何も返しません。参照の一覧は、組み込みモジュールの本文の中の位置を返しません。
- **入れていないもの:** `didSave` は読みません (本文は `didChange` で届きます)。分析の結果 (`verify`、`avail` など) は範囲のとおり入れていません。

### 2 段目の実装

- **型の表:** 補完は、resolver が検査に使う表をそのまま読みます。項目の名前と形は `Root::fields()` (`crates/infracle-core/src/types.rs`)、関係の項目の相手の種類は `Shape::Relation { to, word }` です。補完のために足した表はありません。「必ず書く項目」は表の `FieldSpec.required` を新しく持たせ、`label` (全部の根)、`holds` (`Property`)、`between` (`Link`)、`from` と `to` (`Flow`) に付けました。`MissingField` を出す resolver も、どの項目が欠けているかをこの印から引きます。関係の項目 (`between`、`from`、`to`) は関係を読むとき (`resolve/relations.rs`)、それ以外 (`label`、`holds`) は宣言を組み立てるとき (`resolve/declarations.rs`) に確かめ、文言は `FieldSpec::missing` が項目の形から作ります。型が `Duration` などの種類を要求する項目 (`TypeEntry.constraints` の `Kind`) も必須に数えます。型が既定値を持つ項目は必須に数えません。
- **補完の文脈:** `crates/infracle-lsp/src/complete.rs`。カーソル行が文字列の中ならパスの文脈 (`from "` の直後だけ)、コメントの中なら空です。そうでなければ、字句 (`infracle_syntax::lex`) をカーソルから後ろへ読み、括弧の入れ子ごとに、直近の区切り (`,`、または行頭の `項目名:`) からの印の並びを集めます。文のはじまり (行頭の `const`、`interface`、`import`、`export`、`module`) で読むのをやめます。打ちかけの識別子は文脈に入れません。並びが 5 つの形のどれかに当たれば候補を出し、当たらなければ空です。
- **候補の元:** `Workspace.good` が、範囲ごとに「構文の誤りがなく解決できた最後のモデル」を持ちます。誤りのある解決は置き換えません (まだ一度も構文の誤りなく解決できていない範囲は、最新の解決を使います)。型注釈は `Registry.scope`、項目の名前は `Registry.lookup` した型の根、関係の値は `Model::declarations()` (宣言の名前と種類) から出します。`import { }` の名前と `from "./` のパスは、モデルではなく、モジュールの本文 (組み込みなら `MODULES`、ライブラリならバッファかディスクのファイル) とディレクトリから出します。まだ取り込んでいないモジュールの名前が要るからです。
- **ディスクの変更:** 初期化のとき、クライアントが `workspace.didChangeWatchedFiles.dynamicRegistration` を挙げていれば、`initialized` のあとに `client/registerCapability` (ID は文字列 `infracle-watch`) で `**/*.infra` と `**/MODEL` を登録します。通知を受けたら、開いた文書のあるモデルをすべて解決し直します。読み手はいつもバッファかディスクを読み直すので、捨てるべきディスクの写しはありません。`MODEL` の増減は、解決のたびに範囲を決め直すので、そのまま反映されます。
- **名前の変更:** `crates/infracle-lsp/src/rename.rs`。名前の同一性は、宣言の名前のファイルのパスとバイト位置 (組み込みの種類は型のキー) です。モデルごとにファイルの番号が違うからです。宣言がライブラリのファイルにあるときだけ、ワークスペースのフォルダーの下 (`.`で始まるディレクトリ、`target`、`node_modules` を除く) のすべての範囲を解決して、参照を集めます。それ以外の名前は、文書の範囲だけを見ます。参照の一覧 (`textDocument/references`) も同じ関数が答えるので、ライブラリの名前の参照は開いていないモデルの位置も返します。
- **名前の変更の検査:** 識別子の字句 1 つであること。`const` や `from` などの語は宣言の名前として書けるので、予約語は設けず、書き換えた本文が構文の誤りを増やすなら次の検査が拒みます。変更を書き込んだ本文で、参照を持つすべての範囲を解決し直し、診断のコードごとの数が 1 つでも増えるなら、変更を返さずに誤りを返します。現在の本文と比べる診断も同じ関数で解決し直したものです。診断の数の増減で見るので、名前に意味がある宣言は変更できません。`.from` を省いた `resistsCompromise` が探す `Internet` という名前のネットワークを変えると `NoAttackerOrigin` が増えるので、拒みます (サンプルの `Internet` の宣言 10 個のうち、`resistsCompromise` が頼る 4 個)。
- **位置の単位:** 参照の位置は、その参照を見つけたモデルのバッファまたはディスクの本文から、選んだ単位で数えます。補完の位置は、開いている文書の本文から同じ `LineIndex` で数えます。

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

### 確かめた手順 (2 段目)

- **補完:** `crates/infracle-cli/tests/lsp_edit.rs`。型注釈、項目の名前 (10 の根の種類ごとに、表から出した集合と、必須の項目が先頭に並ぶことを確かめる)、書いた項目が候補から外れること、既定値が詳細に出ること、関係の項目の値 (`in`、`fulfils`、`fulfils: [A, `、`primary(`、`requires: [soft(`、`attaches`、`guardedBy`、`senders`、`Flow` の `from`、型の制約が相手の型を絞る `in` と `fulfils`)、`import { }` の名前 (組み込みとライブラリ。取り込み済みを除く)、`from "./` のパス (ライブラリとディレクトリだけ)、文脈のない位置 (値のあと、コメント、文字列) で空であること、構文の誤りのある本文でも最後に解決できたモデルから出ること。
- **名前の変更:** モデルの中の名前 (宣言からも使う位置からも同じ変更)、`import` の名前の書き換え、開いていないモデルが `import` するライブラリの名前 (参照の一覧と変更)、重なる名前 (`DuplicateDeclaration`、`NameOverlap`) の拒否、識別子でない名前の拒否、組み込みの種類と組み込みモジュールの名前の拒否。
- **全サンプルの掃引:** 同じファイルの `renaming_every_declaration_of_every_sample_keeps_the_model_and_is_undone_by_renaming_back` が、`samples` を複製し、すべてのサンプルのすべての宣言 (`const`、`interface`、`export interface`、872 個) を `名前Renamed` に変更します。書き換えたあと、そのファイルを読むすべてのモデルの `infracle check` の出力が、新しい名前を元に戻し、桁を除くと元の出力と一致すること、逆向きの変更で、書き換えたファイルが元の 1 バイトも違わず戻ることを確かめます。ライブラリの名前の変更 (56 個) は、開いていないファイルも書き換えます。`Internet` の 4 つ (上) は、拒まれることを確かめます。
- **ディスクの変更:** 開いていないファイルをディスク上で書き換えて通知を送ると、開いたモデルの診断が変わること。`MODEL` の増減で範囲が変わること。登録の要求の中身 (2 つのパターン) と、動的登録を挙げないクライアントには要求を送らないこと。
- **Neovim:** `scripts/nvim-lsp-check.lua` に、補完 (型、項目、関係の値、値のあとは空) と名前の変更 (組み込みの `prepareRename` の拒否、変更を適用した本文、重なる名前の拒否) を足しました。

  ```text
  ok   completion after `const C: ` offers the types
  ok   completion in a body offers the fields not yet written
  ok   completion after `in: ` offers the domains only
  ok   completion after a value offers nothing
  ok   prepareRename on the built-in kind `Zone` is refused
  ok   prepareRename on `A` answers
  ok   rename of `A` answers with edits
  ok   the declaration and its use were renamed in the buffer
  ok   renaming onto an existing name is refused
  ```

- **既存の出力:** `scripts/snap.sh` の 1040 ファイルは、作業前と 1 バイトも違いません。
