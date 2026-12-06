# モデルの変種

<!-- constrained-by ./import.md -->
<!-- constrained-by ./lsp.md#モデルの範囲 -->
<!-- derived-from ./roadmap.md#p14-モデルの境界と変種の共有 -->

この文書は、あるモデルをもとにして、宣言の差し替えと削除と追加だけを書いた別のモデル (変種) を作る仕組みを定めます。今は、変種を作るには、もとのファイルを丸ごと写して書き換えるしかありません。`samples/checkout/` と `samples/failover/` の変種は、宣言の大半がもとのファイルの写しです。

## 変種が要る書き換え

今のサンプルの変種を、もとのモデルと宣言の単位で比べた結果です。

| 変種 | もと | 同じ | 書き換え | 削除 | 追加 |
|---|---|---|---|---|---|
| `checkout-fixed` | `checkout` | 17 | `App1`、`App2`、`NatA`、`AppTier` | `Egress`、`LoseApps`、`meetsRto(Checkout, LoseApps)` | 3 |
| `checkout-outage` | `checkout` | 12 | 9 個 | `checkout-fixed` と同じ | 4 |
| `failover-checkout` | `checkout` | 18 | `App1`、`App2`、`Database`、`Checkout` | `LoseApps` と `meetsRto` 3 つ | 2 |
| `failover-fenced` | `failover` | 7 | `Database` | なし | 0 |
| `failover-partition` | `failover` | 5 | `Database` | 性質 2 つ | 2 |
| `failover-always` | `failover` | 5 | `Database` | 性質 2 つ | 5 |

どの変種にも書き換えがあり、ほとんどに削除があります。削除するものには、名前のない表明 (`meetsRto(...)`) もあります。そのため、もとのファイルを取り込んで足すだけの仕組みでは、変種を書けません。

名前で一部の `const` だけを取り込む形も採りません。`fulfils` や `backsUp` は、相手のロールの中身を書き換えるからです。ロールだけを取り込むと、メンバーのない別物になります。取り込むのは、もとのモデル全体です。

## 書き方

`checkout-fixed` の一部です (`App2` と `AppTier` の差し替えは省きました)。

```text
// checkout-fixed.infra
module shop.checkout_fixed
extends "./checkout.infra"

override const App1: Component = { label: "app (1a)", type: "vm", sla: 99.5, mtbf: 720h, mttr: 45m,
  maxRepair: 2h, in: Az1, fulfils: AppTier, requires: [EgressA] }
override const NatA: Component = { label: "NAT gateway (1a)", type: "nat", sla: 99.99,
  estimate: 99.99, in: Az1, fulfils: EgressA }
const NatB: Component = { label: "NAT gateway (1c)", type: "nat", sla: 99.99, estimate: 99.99,
  in: Az2, fulfils: EgressB }
const EgressA: Role = { label: "外向き通信 (1a)", needs: 1 }
const EgressB: Role = { label: "外向き通信 (1c)", needs: 1 }

delete Egress
delete LoseApps
delete meetsRto(Checkout, LoseApps)
```

- `extends "<path>"` は、このファイルが、そのパスのモデルの変種であることを表します。1 つのファイルに 1 つだけ書けます。`module` と `import` のあと、最初の宣言より前に置きます。
- パスの規則は、利用者モジュールの `import` と同じです ([import.md](./import.md#書き方))。`./` か `../` で始まり、`.infra` まで書きます。文字列のまま結合して `.` と `..` を畳みます。
- `override const X: T = { ... }` は、もとのモデルの宣言 `X` を置き換えます。項目は混ぜません。書いた本体が、`X` の新しい本体のすべてです。型 `T` は、もとと違ってもかまいません。
- `delete X` は、もとのモデルの宣言 `X` (`Property` を含む `const`) を取り除きます。
- `delete <検査>` は、もとのモデルの検査の呼び出し (`survives(...)`、`meetsRto(...)`、`tolerates(...).over("zone")` など) を取り除きます。どの呼び出しかは、本文の一致で決めます。比べるときは、空白とコメントを除きます。もとのモデルに同じ検査が 2 つ以上あれば、すべて取り除きます。同じ検査は同じ答えを出すので、1 つだけ残す意味がないからです。
- そのほかの `const` と検査は、もとのモデルに足されます。

`extends` は `interface X extends Y` と同じ語です。どちらも「もとを受け継ぎ、書いたところだけ変える」という意味です。`override` は、TypeScript でクラスのメンバーを親から置き換えるときの語です。`delete` は、TypeScript でオブジェクトの項目を取り除くときの語です。

## 意味

変種のモデルは、次の順で作ります。

1. もとのモデルを作ります。もとがさらに `extends` を持てば、先にそれを作ります。
2. `delete` と `override` を、もとのモデルに当てます。
3. 変種の `const` と検査を足します。
4. できた宣言と検査の全体を、1 つのモデルとして解決します。

並びの規則も決めておきます。出力のいくつか (検査の結果など) は、書いた順に並ぶからです。

- 置き換えた宣言は、もとの位置に残ります。
- 取り除いたものは、並びから消えます。
- 足したものは、もとのモデルのあとに、変種に書いた順で並びます。

もとのモデルの `module`、`import`、`interface` も、変種に受け継がれます。変種は、もとのモデルが取り込んだ型と、もとのファイルの `interface` を、名前で参照できます。変種自身の `module` と `import` も効きます。

## 誤り

黙って落とすものを作りません。取り除いたものがまだ使われていれば、それは誤りです。

| 誤り | 診断 | 位置 |
|---|---|---|
| `override` の名前を、もとのモデルが宣言していない | `NotInBase` | `override` の名前 |
| `delete` の名前か検査が、もとのモデルにない | `NotInBase` | `delete` の対象 |
| 同じ名前や同じ検査に、`override` か `delete` を 2 回書いた | `InvalidClause` | 2 回目 |
| `override` を付けずに、もとのモデルと同じ名前を宣言した。`delete X` のあとに `const X` を書いた場合も含む | `DuplicateDeclaration`。メッセージに「`override const` と書く」と添える | 変種の名前 |
| 取り除いた名前を、残った宣言か検査がまだ参照している | `DeletedInUse`。参照している側の名前と位置を、すべて挙げる | `delete` の名前 |
| `extends` のないファイルに `override` か `delete` がある | `NotInBase` | `override` か `delete` |
| もとのファイルがない、読めない、ライブラリである | `UnknownModule`。メッセージで理由を分ける | `extends` の文字列 |
| `extends` をたどると自分に戻る | `ImportCycle` | 閉路を閉じた `extends` の文字列 |
| `extends` を 2 つ書いた、または宣言のあとに書いた | 構文の誤り | 2 つ目、または `extends` |

`DeletedInUse` の例です。`checkout-fixed` で `delete Egress` と書いたのに、`NatA` の差し替えを忘れたとします。`NatA` は、もとの `checkout.infra` で `fulfils: Egress` と書いています。

次の診断の行と列は、例として示したものです。

```text
checkout-fixed.infra:14:8: error[DeletedInUse]: `Egress` is deleted, but checkout.infra:21:23 (`NatA`) still refers to it; override or delete `NatA`
```

位置を、参照している側 (もとのファイル) ではなく `delete` の行にするのは、直すのが変種のほうだからです。もう 1 つの理由は、言語サーバーで変種を開いたときに、その場で見えることです。

もとのファイルの宣言に付く、そのほかの診断 (たとえば、ロールを取り除いたあとの `OrphanComponent`) は、CLI ではもとのファイルの位置に出します。言語サーバーでの出し方は、[後述](#言語サーバー)のとおりです。

## 置ける場所

最初の段では、変種ももとのモデルも、ファイル 1 つのモデルに限ります。

- `MODEL` のあるディレクトリのメンバーが `extends` を書くと、`InvalidClause` です。
- `extends` の先が、`MODEL` のあるディレクトリのメンバーであっても、そのファイル 1 つをもとのモデルとして読みます。

ディレクトリのモデルを変種のもとにすることは、要る例が出てから足します。

## 言語サーバー

- 変種を開くと、変種ともとのファイル (たどれるすべて) をソースに持つ 1 つのモデルを解決します。もとのファイルの読み手は、ライブラリと同じです。開いているバッファがあればそれを、なければディスクの中身を読みます。
- もとのファイルを開いたときは、そのファイル 1 つのモデルです。変種は読みません。
- **診断:** 変種のモデルの診断のうち、変種のファイルの位置にあるものは、そのまま出します。もとのファイルの位置にあるもののうち、もとのファイルを 1 つのモデルとして解決したときには出ないもの (変種の書き換えで新しく生じたもの) だけを、`extends` の文字列に `in <path>:<line>:<col>: <message>` の形で出します。もとのモデルにもともとある診断は、もとのファイルのバッファにすでに出ているので、変種では繰り返しません。もとのファイルのバッファには、変種の診断を出しません。
- **定義へ移動:** 変種の `override const X` の `X` と `delete X` の `X` は、もとのモデルの `X` の宣言を指します。変種から、もとの宣言へ移動できます。
- **名前の変更:** もとのファイルで宣言した名前を変えると、その名前を `override` や `delete` に書いた変種のファイル、参照している変種のファイルも書き換えます。変種は、開いていないものも含めて、ワークスペースのフォルダーの下から探します。ライブラリの名前と同じ扱いです ([lsp.md](./lsp.md#名前の変更))。

## 段

- **B1:** 構文、組み立て、resolver の診断、CLI、`samples/variants/`、等価性のテスト。言語サーバーは、変種を開いたときに変種ともとのファイルを解決できるところまで (定義へ移動が、もとのファイルに届く)。
- **B2:** 言語サーバーの、もとのファイルの位置の診断を `extends` に出すことと、名前の変更と参照の一覧が変種まで届くこと。実装済み。

## 実装の形

- **構文:** `File` に `extends: Option<Extends>` (パスと位置) を足します。`Item` には次の 2 つを足します。
  - `Const` に `overrides: bool` を持たせ、`override const` を表します。
  - `Delete` を足し、名前か検査の呼び出しを持たせます。
  - `override` と `delete` は、文の先頭でだけ予約語として読みます。
- **組み立て:** `resolve::load` の前に、もとのモデルの項目の列を作り、`delete` と `override` を当て、変種の項目を足します。項目は元のファイルの `FileId` と位置を持ったままにします。もとのファイルの読み込みは、ライブラリと同じ読み手 (`Reader`) を使います。
- **`DeletedInUse`:** 取り除いた名前の集合を resolver に渡します。resolver は、その名前への `UnknownReference` を出す代わりに、参照の位置を集めます。最後に、名前ごとに 1 つの `DeletedInUse` を、`delete` の位置に出します。
- **検査の一致:** 検査の呼び出しの本文を、字句の列 (空白とコメントを除く) で比べます。字句の列は構文解析の字句解析器から取ります。
- **試作:** 試作 (`prototype/infracle_proto.py`) は `extends` を読みません。新しいサンプルは試作との照合に入れず、下の等価性で確かめます。

## 確かめ方

- **既存の出力:** 作業前の出力 1040 ファイル (`scripts/snap.sh`) が 1 バイトも変わりません。新しいサンプルの分だけファイルが増えます。
- **等価性:** 新しいサンプル `samples/variants/` に、`checkout-fixed`、`checkout-outage`、`failover-checkout`、`failover-checkout-fixed`、`failover-partition`、`failover-always` を、もとのファイルを `extends` する形で書き直します。もとのファイルは今の `samples/checkout/checkout.infra` と `samples/failover/failover.infra` を `../` で指し、今のサンプルは変えません。`failover-checkout-fixed` は、`samples/variants/failover-checkout.infra` を `extends` します。これが `extends` の連鎖の実例です。各コマンドの出力を、手で写した今の変種の出力と比べます。違ってよいのは次の 2 つだけです。
  - ファイルのパスと、行と列の番号。
  - 書いた順に並ぶ行の順序。足した宣言が後ろに来るためです。これは、行の集まりとして比べます。

  設計の段階で、手で写した 7 つの変種の宣言を、組み立ての規則どおりの順 (差し替えはもとの位置、足したものは後ろ) に並べ替えて、13 通りのコマンドを走らせました。パスと行と列を除くと、出力はすべて 1 バイトも違いませんでした。並びの規則で答えが変わることは、今のサンプルにはありません。
- **`module` の違うファイル:** もとと変種の `module` が違っても、もとのファイルのローカルな `interface` と `import` した型を、変種から使えることを確かめます。2 つのファイルの `MODEL` ディレクトリでは、今もこれが通ります (設計の段階で確かめた)。今のサンプルの `checkout.infra` は `interface` も `import` も持たないので、これは誤りの例と同じテストで確かめます。
- **誤りの例:** 上の表のすべての行について、決まった診断を出し、異常終了しないことを確かめます。`DeletedInUse` が参照している側をすべて挙げることと、検査の一致が空白とコメントを無視することも確かめます。
- **言語サーバー:** 変種を開いて、次のことを確かめます。
  - もとの宣言へ移動できる。
  - もとのファイルの位置の診断が、`extends` の文字列に出る。
  - もとのファイルで名前を変えると、変種の `override` と `delete` も書き換わる。

## 決めていないこと

- 変種が `override` で項目の一部だけを変える形 (項目を混ぜる差し替え)。今の例では、どれも本体全体を書けば足ります。
- `interface` の差し替えと削除。今の変種に例がありません。
- ディレクトリのモデルを、変種やもとのモデルにすること。

この 3 つは、あとで覆せる既定の選択です。

## 実装の状態

段 B1 と B2 は実装済みです。

- 構文は `File.extends` (`Extends`: パスと文字列の位置)、`Const.overrides`、`Item::Delete` (`DeleteTarget::Name` か `DeleteTarget::Check`) です。`override const` の `Const.span` は `override` から始まります。`override`、`delete`、`extends` が文の先頭の語になるのは、`override` と `delete` の次が名前、`extends` の次が文字列のときだけです。項目名の `delete: true` は今までどおり読めます。`extends` は `module` と `import` のあと、最初の宣言より前に書き、`extends` のあとの `module` と `import` も構文の誤りです。
- 組み立ては `resolve/variants.rs` です。`load_reading` が、ライブラリを分けたあとのメンバーに `assemble` を当てます。もとのファイルは、ライブラリと同じ読み手 (`Reader`) で読み、同じ規則で正規化したパスの `FileId` で `SourceMap` に入ります。項目は元のファイルの `FileId` と位置を持ったままです。もとのファイルは `Model.base_files` に残ります。
- 解決する側は、組み立ての結果を、ファイルの並び (もと、変種) として読みます。`const` の宣言の順は `Model.declaration_order` に記録し、図の並べ替え (`placement`、`network`) は、ファイルの番号と位置ではなく `Model::declared_at` を使います。差し替えた宣言が、もとの位置に並ぶためです。
- 参照する名前は、`args.rs` の `node` 1 か所で引くので、取り除いた名前はそこで `UnknownReference` の代わりに、参照の位置と、参照する側 (宣言の名前か、検査の名前) を集めます。最後に名前ごとに 1 つの `DeletedInUse` を出します。参照する側が複数あれば、位置の順にすべて挙げます。
- `Ref` は、`delete X` の `X` と `override const X` の `X` が、もとの宣言の名前を指す形で記録します。`delete` する検査の引数の名前も、もとの宣言を指します。`override const X` の名前には、もとの宣言を指す `Ref` を、宣言自身の `Ref` より先に置きます。定義へ移動は、先の `Ref` を取ります。
- 言語サーバーは、`extends` を持つファイルを 1 つのファイルのモデルとして今のまま解決し、読み手が開いているバッファ、なければディスクを返します。もとのファイルのバッファには、もとのモデルを開いたときの診断だけが出ます (`Model.base_files` のファイルは、変種のモデルからは送りません)。

### 段 B2 の実装

- **`extends` への診断:** `Workspace::forwarded` (`crates/infracle-lsp/src/workspace.rs`)。変種 (ファイル 1 つの範囲で、`extends` を持つもの) を解決するたびに、`base_files` の各ファイルについて、そのファイルの範囲 (`scope_of`) を単独で解決し、診断を (コード、位置、メッセージ) で突き合わせます。単独では出ない診断だけを、変種の `extends` の文字列に、同じ重さとコードで `in <path>:<line>:<col>: <message>` として足します。単独の解決は、開いているファイルなら今のバッファの解決を使い、開いていなければディスクの中身から解決します。変種を解決し直すたびに計算するので、もとのバッファの編集は、もとを開いていても閉じていても、開いている変種の診断に反映されます。解決は変更のたびに開いたモデルをすべて行うので、もとを編集すると、もとを `extends` する開いた変種 (連鎖の途中も) が再送されます。
- **連鎖の診断:** もとのファイルが 2 つ以上ある連鎖 (`C extends B extends A`) では、ファイルごとにそのファイル単独の範囲と比べます。`B` 自身の位置の診断が `B` を単独で開いても出るなら、`C` の `extends` には出しません。
- **参照の同一性:** `crates/infracle-lsp/src/rename.rs` の `identity` が、差し替えた宣言を、差し替えられた宣言の名前の位置で数えます。resolver が `override const X` の名前に置く `Ref` (差し替えられた宣言を指す) をたどります (`Lineage`)。`override` の連鎖 (`C` が `B` の差し替えを差し替える) では、`B` の差し替えの名前の位置にも、さらにもとを指す `Ref` を resolver が足します (`Resolver::note_replaced`)。連鎖のどの位置の名前からでも、同じ宣言を指します。B1 で `override const X` の名前から名前を変えると、変種の中の使う位置が漏れた誤りは、これで直りました。
- **探す範囲:** 宣言がライブラリのファイルにあれば、ワークスペースのすべての範囲 (今までどおり)。それ以外のファイルにあれば、開いた範囲、そのファイルの範囲、ワークスペースのフォルダーの下の `extends` を持つすべてのファイル (`Workspace::variant_scopes`) を解決し、参照を集めます。もとのファイルが `MODEL` のあるディレクトリのメンバーでも、そのディレクトリのモデルを見ます。`extends` の連鎖がそのファイルに届かない変種は、参照を 1 つも持たず、結果に影響しません。
- **名前の変更の検査:** 参照を持つすべての範囲で、診断の数が増えないことを確かめます。名前が見つかった範囲は、新しい位置が重複していても数えます。変種が同じ名前の `const` を宣言していれば、変種のモデルの `DuplicateDeclaration` で拒みます。

### 設計で補った点

この文書に書いていなかったことを、次のように決めました。どれも、あとで覆せる既定の選択です。

- `MODEL` のあるディレクトリのメンバーかどうかは、読み込む側のファイルの数で決めます。モデルのメンバーが 2 つ以上あるとき、`extends` は `InvalidClause` です。`MODEL` のあるディレクトリに `.infra` が 1 つしかないときは、ファイル 1 つのモデルと区別できず、変種として読みます。
- `extends` の先が `./` か `../` で始まらない文字列 (`"aws"` や `"base.infra"`) は、絶対パスと同じく `UnknownModule` です。
- もとのファイルが読めない、ライブラリである、閉路になるなど、もとが作れないときは、その変種の `override const` を普通の `const` として読み、`delete` を捨てます。誤りは `extends` の 1 つだけで、`NotInBase` は続けて出しません。
- `override` が `NotInBase` のときも、その `const` は残します。そうしないと、その名前を使う宣言が続けて `UnknownReference` になります。
- `override` か `delete` を同じ名前に 2 回書くと、2 回目を捨てます。`override` のあとの `delete` も、`delete` のあとの `override` も 2 回目です。
- 名前が `interface` のものを `override` か `delete` すると、`NotInBase` で、メッセージが「`interface` は対象にならない」と言います。
- `const X` が `DuplicateDeclaration` のとき、その `const` は捨てます。もとの `X` が残ります (`delete X` のあとなら、`X` はなくなります)。
- `delete X` のあとの `const X` の規則は、同じファイルの中だけです。連鎖の途中のファイルが取り除いた名前は、上のファイルから見ればもとのモデルにない名前で、`const X` で宣言できます。
- `DeletedInUse` の参照する側は、宣言なら `` `NatA` ``、検査なら ``check `meetsRto` `` と書きます。場所は、`path:line:col` です。
- `delete <検査>` は、もとのモデルの連鎖のすべてのファイルの検査を探します。同じ変種が足した検査は、取り除く対象に入りません。

段 B2 で、この文書に書いていなかったことを、次のように決めました。どれも、あとで覆せる既定の選択です。

- `extends` の文字列に出す診断は、`extends` の連鎖のすべてのもとのファイル (途中の変種を含む) の位置のものです。出す先は、その変種自身の `extends` だけです。途中の変種の `extends` には、その変種を開いたときに、その変種の解決が出します。
- 「もとのファイルが単独で出す診断」は、そのファイルの範囲 (`scope_of`) を単独で解決した診断です。変種ともとが `MODEL` のあるディレクトリのメンバーなら、そのディレクトリの診断です。
- 診断の突き合わせは、コード、ファイルの中のバイト位置、メッセージが同じかどうかです。同じ診断が 2 つあれば、どちらも出ません。
- 変種の `override const X` の名前は、定義へ移動では、すぐ下のもとの宣言を指します (連鎖の途中が差し替えていれば、その差し替え)。名前の変更と参照の一覧では、連鎖の最初の宣言と同じ名前として数えます。
- 変種を探すのは、ワークスペースのフォルダーの下の、`extends` を持つ `.infra` ファイルです。`MODEL` のあるディレクトリのメンバーは、`extends` を持てないので探しません。シンボリックリンクはたどります。フォルダーとバッファのパスの綴りが違っても (リンクをたどる前と後)、実際のパスが同じなら同じファイルです。言語サーバーは、1 つのファイルを 1 つのパスで呼びます。開いていればバッファのパス、開いていなければワークスペースのフォルダーの下のパス、どちらでもなければリンクをすべてたどったパスです。
- 名前の変更で、変種が同じ名前を宣言していて衝突するときの誤りは、変種のモデルで出る `DuplicateDeclaration` です。専用の文言は足しません。
