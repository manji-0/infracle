# 構成図

<!-- constrained-by ./language-reference.md#型と宣言 -->
<!-- constrained-by ./network.md#経路の選び方 -->

この文書は、モデルから Mermaid の構成図を出すコマンド `infracle diagram` を定めます。[ロードマップ](./roadmap.md#p5-図と-lsp) の P5 のうち、図の部分です。言語サーバーは扱いません。

## 問い

- モデルに書いた配置、冗長構成、ネットワークの形が、意図どおりかを一目で確かめられるか。
- 単一障害点 (大きさ 1 の最小カットセット) が、図のどこにあるかが見えるか。

テキストのモデルは、宣言を 1 つずつ読めば正確ですが、「ゾーン 1a に何が集まっているか」「同じロケーションに専用線が 2 本あるか」は、全体を頭の中で組み立てないと分かりません。図はそれを見せます。さらに、検査の結果 (単一障害点) を図に重ねて、どこを直せばよいかを示します。

## コマンド

| コマンド | 出力 |
|---|---|
| `infracle diagram MODEL` | 配置の図 (`--view placement` と同じ) |
| `infracle diagram --view placement MODEL` | 障害ドメインと、そこに置いたもの、ロール、サービス |
| `infracle diagram --view network MODEL` | ネットワーク、付いているもの、回線、経路、接続 |

- 出力は Mermaid の `flowchart` で、標準出力へ書きます。Markdown のコードブロックの囲みは付けません。
- モデルにエラーがあれば、`check` と同じ診断を標準エラーへ出し、図を出さずに終了コード 1 です。警告だけなら、図を出して終了コード 0 です。
- `--basis` は受け付けません。図が読む単一障害点は、数値によらず構造だけで決まるからです ([単一障害点](#単一障害点))。

## 図の作り方の共通の規則

- **ノードの ID は宣言の名前です。** `cuts` や `paths` の出力と突き合わせられるようにします。Mermaid が ID として読めない名前 (`end`、`graph`、`subgraph`、`style`、`class`、`classDef`、`click`、`linkStyle`、`default`、`direction` と、大文字小文字だけ違うもの) には、先頭に `n_` を付けます。
- **ノードの表示は、名前と `label` の 2 行です。** `App1["App1<br/>app (1a)"]` の形です。`label` の `"` は `#quot;` に、`<` と `>` は `#lt;` と `#gt;` に置き換えます。
- **矢印の前後には空白を置きます。** `o` や `x` で始まる ID が、矢印の一部 (`--o`、`--x`) として読まれないようにするためです。
- **並びは宣言の順です。** ファイルが複数あれば、ファイル名の順、その中の宣言の順です。同じモデルからは、いつも同じ文字列が出ます。スナップショットのテストは、これに頼ります。

形は種類ごとに決めます。

| 種類 | 形 | 例 |
|---|---|---|
| コンポーネント | 四角 | `Db1["Db1<br/>db primary"]` |
| ロール | 角丸 (stadium) | `Database(["Database<br/>db<br/>failover, 1 of 2"])` |
| サービス | 二重線の四角 (subroutine) | `Orders[["Orders<br/>orders"]]` |
| 接続 (配置の図) | 旗形 (asymmetric) | `PayA>"PayA<br/>app (1a) → 決済"]` |
| ネットワーク (配置の図) | 六角形 | `PrivateA{{"PrivateA<br/>private (1a)"}}` |
| 回線 (配置の図) | 平行四辺形 | `Dx1[/"Dx1<br/>専用線 1 (TY2)"/]` |
| ドメイン、ネットワーク (ネットワークの図) | `subgraph` | |

ロールの 3 行目は、`mode` (あれば) と `needs` とメンバーの数です。`failover, 1 of 2` は、2 つのメンバーのうち 1 つが要るフェイルオーバーです。

## 配置の図

障害ドメインを入れ子の `subgraph` にし、その中に置いたものを描きます。同じドメインに何が集まっているかが見えます。

- **ドメイン:** `in` の親子 (リージョンの中のゾーンなど) で入れ子にします。親がいくつもあるドメインは、最初の親の中に描き、ほかの親へは点線 `-.-` を引きます。
- **置いたもの:** `in` を持つコンポーネント、ネットワーク、回線を、そのドメインの `subgraph` の中に描きます。`in` が 2 つ以上あれば、ほかのどれかを祖先に持つものを除いた残りのうち、最初のものの中に描きます。残りがほかにもあれば、そこへ点線 `-.-` を引きます。
- **置かないもの:** `in` のないコンポーネント (`scope` が `external` や `global` のものを含む)、ロール、サービス、接続は、どの `subgraph` にも入れません。
- **数値のないネットワーク:** 描きます。それ自身は止まりませんが、置かれたドメインとともに止まるので、ゾーンに何が集まっているかの一部です。
- **辺:**

| 関係 | 辺 |
|---|---|
| `fulfils` | メンバー `-->` ロール。プライマリは `-->|primary|` |
| `requires` (hard) | 依存する側 `-->` 依存される側 |
| `requires` (soft) | 依存する側 `-.->|soft|` 依存される側 |
| サービスや部品が `requires` する接続 | 依存する側 `-->` 接続 |

配置の図は、`attaches`、`partOf`、`routes`、`between` を描きません。それはネットワークの図の役目です。

### 例 (配置の図)

[samples/failover/failover.infra](../samples/failover/failover.infra) の配置の図は、次の形です。

```text
flowchart TB
  %% infracle diagram --view placement
  %% single points of failure: none
  subgraph Az1["Az1<br/>zone a"]
    Db1["Db1<br/>db primary"]
  end
  subgraph Az2["Az2<br/>zone c"]
    Db2["Db2<br/>db standby"]
  end
  Database(["Database<br/>db<br/>failover, 1 of 2"])
  Orders[["Orders<br/>orders"]]
  Db1 -->|primary| Database
  Db2 --> Database
  Orders --> Database
  classDef spof stroke:#c00,stroke-width:3px
```

## ネットワークの図

ネットワークを `partOf` の入れ子の `subgraph` にし、その中に付いているコンポーネントを描きます。回線、経路、接続を辺で描きます。

- **ネットワーク:** `partOf` の親子で入れ子にします。ドメインは描きません。
- **コンポーネント:** `attaches` が 1 つなら、そのネットワークの中に描きます。2 つ以上なら、それらの共通の祖先のうち最も深いネットワークの中に描き (なければどの `subgraph` にも入れない)、付いている各ネットワークへ `---` を引きます。`attaches` のないコンポーネントは、経路のホップか接続の端点に使われるときだけ描きます。
- **回線:** 両端のネットワークを `<-->` で結び、ラベルに名前と、`in` のドメインの名前を書きます。`Dx1 (TY2)` の形です。ロケーションの共有が、ラベルで見えるようにするためです。
- **経路:** ネットワーク `-.->` ホップのコンポーネント。ラベルはキーで、`default` か宛先のネットワークの名前です。同じネットワークから同じホップへの経路が複数あれば、1 本の辺にまとめ、キーを `, ` で並べます。ホップが回線の経路は描きません。回線の辺が、すでにそのネットワーク (かその祖先) から出ているからです。どの宛先がどの回線を通るかは、`paths` で見ます。
- **接続:** 始点 `==>` 終点。ラベルは接続の名前です。端点がネットワークなら、その `subgraph` を端にします。
- ロール、サービスは描きません。

### 例 (ネットワークの図)

[samples/network/shop-network.infra](../samples/network/shop-network.infra) のネットワークの図は、次の形です (経路と接続の辺の一部を省いています)。

```text
flowchart LR
  %% infracle diagram --view network
  %% single points of failure: Az1 (LedgerA, PayA), Az2 (PayB), Igw (PayA, PayB, UserIn), Internet (PayA, PayB, UserIn), NatA (PayA), NatB (PayB), TY2 (LedgerA), Tokyo (LedgerA, PayA, PayB, UserIn)
  subgraph Internet["Internet<br/>インターネット"]
    PayGw["PayGw<br/>payment gateway"]
  end
  subgraph Vpc["Vpc<br/>shop VPC"]
    subgraph PublicA["PublicA<br/>public (1a)"]
      NatA["NatA<br/>NAT (1a)"]
    end
    subgraph PublicB["PublicB<br/>public (1c)"]
      NatB["NatB<br/>NAT (1c)"]
    end
    subgraph PrivateA["PrivateA<br/>private (1a)"]
      App1["App1<br/>app (1a)"]
    end
    subgraph PrivateB["PrivateB<br/>private (1c)"]
      App2["App2<br/>app (1c)"]
    end
    Lb["Lb<br/>ALB"]
  end
  subgraph OnPrem["OnPrem<br/>社内 LAN"]
    Ledger["Ledger<br/>台帳 (社内)"]
  end
  Igw["Igw<br/>internet gateway"]
  Igw --- Vpc
  Igw --- Internet
  Lb --- PublicA
  Lb --- PublicB
  PrivateA <-->|"Dx1 (TY2)"| OnPrem
  PrivateA <-->|"Dx2 (TY2)"| OnPrem
  Internet -.->|"PublicA, PublicB"| Igw
  PrivateA -.->|default| NatA
  App1 ==>|PayA| PayGw
  App1 ==>|LedgerA| Ledger
  classDef spof stroke:#c00,stroke-width:3px
  class Igw,NatA,NatB spof
  style Internet stroke:#c00,stroke-width:3px
```

- `Lb` は `PublicA` と `PublicB` に付くので、共通の祖先 `Vpc` の中に描き、2 本の `---` を引きます。`Igw` は `Vpc` と `Internet` に付き、共通の祖先がないので、どの `subgraph` にも入れません。
- `PrivateA` の経路 `OnPrem: [Dx1, Dx2]` は描きません。2 本の回線の辺が描かれていて、ラベルの `(TY2)` で同じロケーションにあることが見えます。

## 単一障害点

どちらの図も、単一障害点を赤い太線で示し、先頭のコメントに一覧を書きます。

- **定義:** 配置の図ではサービスの、ネットワークの図では接続の、大きさ 1 の最小カットセットに入る基本事象です。`cuts` と同じ計算で、大きさの上限を 1 にしたものです。カットセットは構造関数だけから決まり、数値を読みません。
- **コメント:** `%% single points of failure: ` のあとに、事象の名前を名前順に並べ、それぞれに、その事象で止まるサービスか接続の名前を、名前順に括弧で添えます。なければ `none` です。図に描かない事象 (ネットワークの図のドメインなど) も、コメントには載せます。
- **強調:** 図に描いたものだけに付けます。ノードは `classDef spof` と `class`、`subgraph` は `style`、回線の辺は `linkStyle` で、どれも `stroke:#c00,stroke-width:3px` です。`classDef spof` の行は、単一障害点がなくても書きます。
- フェイルオーバーの切り替え中の停止 (フェイルオーバー項) は、単一障害点に数えません。カットセットにないものだからです。

## 検査

- **スナップショット:** `samples/` のすべてのモデルについて、2 つの図の出力をファイルに固定し、テストで比べます。変えるときは、出力ファイルを更新するコミットで差分を見ます。
- **描画:** スナップショットが Mermaid で描画できることは、テストに含めません。描画にはブラウザか Node の Mermaid が要り、この開発環境では使えないためです。代わりに、ID、ラベルのエスケープ、矢印の書き方を上の規則に固定し、規則ごとにテストします。描画の確認は、Mermaid を表示できる環境 (GitHub の Markdown など) で人が行います。
- **単一障害点:** 一覧が `cuts --max-cut 1` の大きさ 1 のカットセットと一致することを、全サンプルで確かめるテストを持ちます。

## 実装で解釈した点

<!-- derived-from #図の作り方の共通の規則 -->

実装 (`crates/infracle-emit/`) が、この文書の書き方から 1 つに決めた点です。ほかの読み方もありえるものは、そう書きます。

**描く順と辺の順**

- 並びは、ファイル、ファイルの中の位置の順で、種類をまたぎます。ドメインの `subgraph`、置いたもの、置かないものが、宣言した順にまじります。`subgraph` の中も同じです。ネットワークの図の例で子のネットワークがコンポーネントより前に並ぶのは、ネットワークを先に宣言しているからです。
- 辺の並びは、配置の図では、点線 `-.-`、`fulfils` (ロールの宣言順、その中でメンバーの順)、`requires` (依存する側の宣言順、その中で書いた順) です。ネットワークの図では、`---`、回線、経路 (ネットワークの宣言順)、接続 (宣言順) です。例の並びと合っています。
- 強調の行は、`classDef`、`class`、`style`、`linkStyle` の順です。`class` と `style` の並びは宣言の順です。`linkStyle` の番号は、図に書いた辺の 0 から数えた位置です。
- `n_` を付けた ID が、別の宣言の名前 (`end` と `n_end` を両方宣言した場合など) とぶつかるときの扱いは、決めていません。ぶつかったままの図を出します。

**辺のラベル**

- ラベルは、英数字と `_` だけなら、そのまま書きます (`primary`、`soft`、`default`、`PayA`)。そうでなければ、`"` で囲みます (`"Dx1 (TY2)"`、`"PublicA, PublicB"`)。例の書き方に合わせています。
- 回線のラベルの `in` が 2 つ以上なら、ドメインの名前を `, ` で並べます (`Dx1 (TY2, Osaka)`)。`in` がなければ、名前だけです。
- 同じホップへの経路をまとめるキーの並びは、経路を書いた順です。

**置き場所**

- 配置の図で、`in` のないネットワークと回線は、どの `subgraph` にも入れず、ほかの「置かないもの」と同じに描きます。この文書は、置かないもののなかに挙げていませんが、描かないとも書いていません。
- ネットワークの図で、`attaches` のないコンポーネントを、経路のホップや接続の端点に使うときは、どの `subgraph` にも入れずに描きます。
- `attaches` が 2 つ以上のときの「共通の祖先」には、付いているネットワーク自身を含めます。`Vpc` と、その中の `PublicA` に付くコンポーネントは `Vpc` の中に描き、`Vpc` へも `PublicA` へも `---` を引きます。自分を囲む `subgraph` への辺は、Mermaid が描けないことがあるので、この形のモデルが出たら見直します。
- 複数の親を持つドメインの点線は、子から 2 番目以降の親へ引きます。置いたものの点線は、置いたものからほかのドメインへ引きます。
- ロールの 3 行目の `mode` は、今は `failover` だけです。

**単一障害点**

- 基本事象には、数値のあるものも、ないものも入ります。計算は `--basis estimate` の構造です。`--basis sla` で基本事象になるロールは、入りません。
- 常に止まるサービスや接続の空のカットセットは、単一障害点に数えません。

**出力**

- 診断は、エラーのときも警告だけのときも標準エラー出力へ出します。標準出力は、図だけです。
- カットセットが BDD の節点数の上限を超えたときは、図を出さず、終了コード 2 です ([CLI リファレンス](./cli-reference.md#diagram))。
- `&` と `#` はエスケープしません。`label` に `#` と `;` を続けて書くと、Mermaid が文字コードとして読むことがあります。

**この文書が誤りかもしれない点**

- 「置いたもの」の規則は、`in` が 2 つ以上のとき、**ほかのどれかを祖先に持つもの** (より内側のドメイン) を除きます。`in: [Tokyo, Az1]` で `Az1` が `Tokyo` の中なら、`Az1` を除き `Tokyo` の中へ描くので、図から「`Az1` にある」が消えます。内側のドメインを残す読み (祖先を除く) のほうが、止まる範囲を正しく見せます。この実装は、書かれたとおりに従っています。どちらにするかは、決めてから規則とテストを変えます。サンプルに、この形のモデルはありません。

## 範囲に入れないもの

- 図の配置の調整 (向き、間隔、色の選択)。Mermaid に任せます。
- シナリオの適用 (`--scenario` で、止まるものを塗る)。必要になれば、単一障害点の強調と同じ仕組みで足せます。
- 言語サーバー。P5 の残りとして、別に設計します。
- SVG や PNG の出力。Mermaid を描画する道具に任せます。
