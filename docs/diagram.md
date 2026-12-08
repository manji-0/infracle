# 構成図

<!-- constrained-by ./language-reference.md#型と宣言 -->
<!-- constrained-by ./network.md#経路の選び方 -->

この文書は、モデルから Mermaid の構成図を出すコマンド `infracle diagram` を定めます。[ロードマップ](./roadmap.md#p5-図と-lsp) の P5 のうち、図の部分です。言語サーバーは扱いません。

## 問い

- モデルに書いた配置、冗長構成、ネットワークの形が、意図どおりかを一目で確かめられるか。
- 単一障害点 (大きさ 1 の最小カットセット) が、図のどこにあるかが見えるか。

テキストのモデルは、宣言を 1 つずつ読めば正確ですが、「ゾーン 1a に何が集まっているか」「同じロケーションに専用線が 2 本あるか」は、全体を頭の中で組み立てないと分かりません。図はそれを見せます。さらに、検査の結果 (単一障害点) を図に重ねて、どこを直せばよいかを示します。

図は、答える問いで分けます。1 つの図ですべての問いに答えようとすると、複製のリングのように論理では 1 つで配置では散らばるものを描くときに、線がメンバーの数の掛け算で増えて読めなくなります。Loki と Cortex の実験では、アーキテクチャの図の線が 147 本と 265 本になりました ([prototype/distributed/README.md](../prototype/distributed/README.md))。

| 図 | 答える問い | 描くもの |
|---|---|---|
| 配置 | 何がどの障害ドメインにあるか | ドメインと、そこに置いたもの。所属するロールは文字で書き、線は引かない |
| ネットワーク | どのネットワークと回線を通って届くか | ネットワーク、回線、経路、接続 |
| アーキテクチャ | リクエストが何をどの順に通るか。単一障害点はどこか。冗長の形 (3 つのうち 2 つ、ゾーンに 1 つずつ) はどうか | ロールを 1 つの節点に畳み、依存の線で結ぶ |

## コマンド

| コマンド | 出力 |
|---|---|
| `infracle diagram MODEL` | 配置の図 (`--view placement` と同じ) |
| `infracle diagram --view placement MODEL` | 障害ドメインと、そこに置いたもの。所属するロールを文字で添える |
| `infracle diagram --view network MODEL` | ネットワーク、付いているもの、回線、経路、接続 |
| `infracle diagram --view architecture MODEL` | 障害ドメインと、そこに置いた止まりうるもの。リクエストの通り道の順に結び、単一障害点を置いた場所に書く |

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
| ロール (アーキテクチャの図で畳んだもの) | 角丸 (stadium) | `AppTier(["AppTier<br/>注文 API<br/>1 of 2"])` |
| サービス | 二重線の四角 (subroutine) | `Orders[["Orders<br/>orders"]]` |
| 接続 (配置の図) | 旗形 (asymmetric) | `PayA>"PayA<br/>app (1a) → 決済"]` |
| ネットワーク (配置の図) | 六角形 | `PrivateA{{"PrivateA<br/>private (1a)"}}` |
| 回線 (配置の図) | 平行四辺形 | `Dx1[/"Dx1<br/>専用線 1 (TY2)"/]` |
| ドメイン、ネットワーク (ネットワークの図) | `subgraph` | |

ロールの 3 行目は、`mode` (あれば) と `needs` とメンバーの数です。`failover, 1 of 2` は、2 つのメンバーのうち 1 つが要るフェイルオーバーです。`replicas` のロール ([replicas.md](./replicas.md)) では、`2 of 3 replicas` (複製 3 つのうち 2 つが要る) と書き、`spreadOver` があれば `, one per zone` のように階層を続けます。

## 配置の図

障害ドメインを入れ子の `subgraph` にし、その中に置いたものを描きます。何がどのドメインにあるかを見せる図です。依存の線は引きません。依存はアーキテクチャの図が描きます。

- **ドメイン:** `in` の親子 (リージョンの中のゾーンなど) で入れ子にします。親がいくつもあるドメインは、最初の親の中に描き、ほかの親へは点線 `-.-` を引きます。
- **置いたもの:** `in` を持つコンポーネント、ネットワーク、回線を、そのドメインの `subgraph` の中に描きます。`in` が 2 つ以上あれば、ほかのどれかの祖先であるものを除いた残り (最も内側のドメイン) のうち、最初のものの中に描きます。`in: [Tokyo, Az1]` は `Az1` の中に描きます。止まる範囲が最も狭いドメインを見せるためです。残りがほかにもあれば、そこへ点線 `-.-` を引きます。
- **置かないもの:** `in` のないコンポーネント (`scope` が `external` や `global` のものを含む) は、どの `subgraph` にも入れずに描きます。
- **描かないもの:** ロール、サービス、接続です。どれも置き場所を持ちません。
- **数値のないネットワーク:** 描きます。それ自身は止まりませんが、置かれたドメインとともに止まるので、ゾーンに何が集まっているかの一部です。
- **所属するロール:** コンポーネントが `fulfils` するロールの名前を、ノードの最後の行に `fulfils ` に続けて、ロールの宣言の順に `, ` で区切って書きます。プライマリなら名前のあとに ` (primary)` を付けます。`Db1["Db1<br/>db primary<br/>fulfils Database (primary)"]` の形です。
- **線:** 複数の親を持つドメインと、2 つ以上のドメインに置いたものの点線 `-.-` だけです。
- **縦に積む:** 同じ `subgraph` の直下に描くもの (`subgraph` は除く) を、描く順に 6 つずつ縦に積みます。上下に並ぶ 2 つを、描かれない線 `~~~` で結びます。どこにも置かないものも、同じように積みます。線のない図では、Mermaid は同じ `subgraph` の中身を横 1 列に並べます。そのため、ゾーンに 18 個の部品がある Cortex のモデルは、横に長すぎて読めませんでした。

配置の図は、`attaches`、`partOf`、`routes`、`between` を描きません。それはネットワークの図の役目です。

### 例 (配置の図)

[samples/failover/failover.infra](../samples/failover/failover.infra) の配置の図は、次の形です。

```text
flowchart TB
  %% infracle diagram --view placement
  %% single points of failure: none
  subgraph Az1["Az1<br/>zone a"]
    Db1["Db1<br/>db primary<br/>fulfils Database (primary)"]
  end
  subgraph Az2["Az2<br/>zone c"]
    Db2["Db2<br/>db standby<br/>fulfils Database"]
  end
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

## アーキテクチャの図

<!-- constrained-by #単一障害点 -->

レビューや資料に使う構成図です。配置の図とネットワークの図は、宣言をそのまま描く確かめ用の図です。ロールの箱や数値のないサブネットまで並ぶので、リクエストがどこを通り、どこで止まるかは読み取りにくくなります。アーキテクチャの図は、AWS や Google Cloud の構成図の慣習に合わせて、次の形にします。

- 左から右へ、リクエストの通り道の順に並べます (`flowchart LR`)。
- 障害ドメインを箱にし、その中に止まりうるものを置きます。
- 単一障害点は、置かれた場所で、塗りと文字で示します。図の端の一覧まで目を動かさなくても分かるようにするためです。

### 描くもの

- **ドメイン:** 配置の図と同じ入れ子の `subgraph` です。親が複数あるときの点線も同じです。ただし、描くものが 1 つも入らないドメインは描きません。ロールに畳んだメンバーしか置かれていないゾーンがこれに当たります。強い単一障害点のドメインだけは、空でも描いて印を付けます。
- **止まりうるもの:** コンポーネント、回線、数値を持つネットワークを、配置の図と同じ規則でドメインの中に置きます。形も配置の図と同じです。ロールに畳んだメンバーは描きません。
- **ロール:** メンバーが 2 つ以上あり、フェイルオーバーでないロールは、メンバーを 1 つの角丸の節点に畳みます。
  - 節点の行は、名前、`label`、要る数 (`2 of 3`、`2 of 3 replicas, one per zone`) です。要る数の書き方は、[共通の規則](#図の作り方の共通の規則) のロールと同じです。
  - 節点は、すべてのメンバーが共通に入るドメインのうち、いちばん内側のものの中に置きます。ゾーンに 1 つずつ置いたリングは、リージョンの中に入ります。共通のドメインがなければ、どの `subgraph` にも入れません。
  - フェイルオーバーのロールと、メンバーが 1 つのロールは畳みません。フェイルオーバーのロールは、プライマリがどのゾーンにあるかで、ゾーンが落ちたときに切り替えが起きるかどうかが変わるからです。
  - 1 つのコンポーネントが畳むロールの 2 つ以上に属すときは、宣言の順で最初のロールに畳みます。ほかのロールの節点も描きます。
- **サービス:** どの `subgraph` にも入れません。濃い色で塗ります。
- **描かないもの:** 接続は、箱を描かずに線へ畳みます (次の節)。数値のないネットワークも描きません。自分だけでは止まらず、置かれたドメインと一緒に止まるだけで、そのドメインは描かれているからです。

### 線

線はすべて、依存する側から依存される側へ向けます。リクエストの向きと同じです。

| 関係 | 線 |
|---|---|
| 畳んだロール `R` への `requires` (hard) | 依存する側 `-->` `R` の節点 |
| 畳まないロール `R` への `requires` (hard) | 依存する側 `-->` `R` のメンバー。フェイルオーバーのロールなら、プライマリだけへ引きます |
| ロールへの `requires` (soft) | hard と同じ相手へ `-.->|soft|`。猶予があれば `-.->|"soft 60m"|` |
| 接続 `F` への `requires` | 依存する側 `-->` `F` の経路をたどる線 (下の説明) |
| フェイルオーバーのロール | プライマリ `-.->|replica|` ほかのメンバー |
| `backsUp` | ロールの線の相手 (節点、プライマリかメンバー) `-.->|backup|` バックアップを置くコンポーネント |
| 何からも `requires` されない接続 | 経路をたどる線 |

- **畳んだメンバーが端になる線:** メンバー自身の `requires`、経路のホップ、バックアップの線は、メンバーの代わりにロールの節点を端にします。そのため、節点から出る線は、メンバーのどれかが持つ依存を合わせたものです。節点から同じ節点への線は描きません。
- **ロールが依存する側のとき:** 畳んだロールは、節点から引きます。畳まないロールは、すべてのメンバーから引きます。スタンバイも、昇格すれば同じものに依存するからです。
- **接続の経路をたどる線:** `paths` の経路ごとに、始点、通るものを順に結び、終点までつなぎます。通るものは、ホップ (コンポーネントか回線) と、数値を持つネットワークです。端点のネットワークに数値がなければ、その端は描きません。依存する側が接続の始点そのものなら、始点からつなぎます。経路が複数あれば、同じ線は 1 本にまとめます。
- **何からも `requires` されない接続:** 接続そのものが、モデルで守りたいものです。`samples/terraform` のように、サービスがなく接続だけのモデルがこれに当たります。経路をたどる線を、依存する側なしで描きます。
- **重ねて引かない:** 同じ 2 つを結ぶ、同じ種類と同じラベルの線は 1 本にします。
- **ほかの道で届く実線は省きます:** 実線 `-->` のうち、ほかの実線をたどっても同じ相手に届くものを、宣言の順に 1 本ずつ外します。外すたびに、残りで届くかを確かめ直します。そのため、どこからどこへ届くかは変わりません。たとえば、サービスが LB とその先のサーバーの両方に依存していても、サービスから LB への線だけが残ります。点線は外しません。

### 単一障害点の 2 つの強さ

単一障害点を、止めるものによって 2 つに分けます。どちらも、配置の図とネットワークの図の単一障害点を合わせたものから分けます。

- **強い単一障害点:** サービスを止める事象と、どのサービスも依存しない接続を止める事象です。サービスが接続に依存するとは、サービスから `requires` とロールのメンバーをたどって、その接続に届くことです。赤く塗って太線で囲み、ノードの最後の行に `SPOF` と書きます。ドメインは `subgraph` を赤い太線で囲み、名前の下に `SPOF` と書きます。
- **弱い単一障害点:** サービスが依存する接続だけを止め、どのサービスも止めない事象です。その接続に依存するサービスが止まらないので、冗長な経路の片側にあり、ほかの経路がサービスを支えています。ゾーンごとに 1 つある NAT ゲートウェイがこれに当たります。橙に塗って破線で囲み、`SPOF of PayA` のように止める接続の名前を書きます。サービスのないモデルで部品だけが接続に依存しても、この説明は成り立たないので、強い単一障害点にします。ドメインには印を付けません。ドメインが接続を止めるのは、その接続の端点か通るものを中に持つからで、中に描いたものが示しています。
- **畳んだメンバーの印:** 畳んだメンバーが強い単一障害点なら、ロールの節点を強いノードと同じに塗り、最後の行に `SPOF: IngA0, IngB0` と、そのメンバーを宣言の順に書きます。弱い単一障害点のメンバーしかなければ、弱いノードと同じに塗り、`SPOF of PayA: NatA` の行をメンバーごとに書きます。ロールそのものは事象ではないので、印は畳んだメンバーのものです。
- **色だけに頼りません:** 弱いほうは破線にし、文字でも区別します。白黒の印刷や色覚の違いでも、2 つが分かるようにするためです。
- **コメント:** 1 行目は、ほかの図と同じ `%% single points of failure: ` で、強い単一障害点を並べます。2 行目は `%% single points of failure of required flows only: ` で、弱い単一障害点を並べます。`required flows` は、サービスが依存する接続のことです。どちらも、事象ごとに、止めるサービスと接続を名前順に括弧で添えます。なければ `none` です。

| 対象 | 書き方 |
|---|---|
| サービス | `classDef service fill:#1f2328,stroke:#1f2328,color:#fff` |
| 強いノード | `classDef spof fill:#ffe5e5,stroke:#d1242f,stroke-width:3px,color:#000` |
| 弱いノード | `classDef flowspof fill:#fff1db,stroke:#bc6c00,stroke-width:2px,stroke-dasharray:6 4,color:#000` |
| 強いドメイン | `style X stroke:#d1242f,stroke-width:3px` |

`color:#000` は、暗い配色の表示でも、薄い塗りの上の文字を読めるようにするためです。Mermaid の `classDef` は `,` で項目を区切るので、破線の値は `6 4` と空白で書きます。

### 例 (アーキテクチャの図)

`samples/metrics/shop-routed.infra` の出力です。

```text
flowchart LR
  %% infracle diagram --view architecture
  %% single points of failure: Dns (Checkout), Igw (Checkout, PayA, PayB), Internet (Checkout, PayA, PayB), Lb (Checkout), PayGw (Checkout), Tokyo (Checkout, PayA, PayB)
  %% single points of failure of required flows only: Az1 (PayA), Az2 (PayB), NatA (PayA), NatB (PayB)
  subgraph Tokyo["Tokyo<br/>ap-northeast-1<br/>SPOF"]
    subgraph Az1["Az1<br/>ap-northeast-1a"]
      NatA["NatA<br/>NAT gateway (1a)<br/>SPOF of PayA"]
      Db1["Db1<br/>RDS primary (1a)"]
    end
    subgraph Az2["Az2<br/>ap-northeast-1c"]
      NatB["NatB<br/>NAT gateway (1c)<br/>SPOF of PayB"]
      Db2["Db2<br/>RDS standby (1c)"]
    end
    Lb["Lb<br/>ALB<br/>SPOF"]
    Igw["Igw<br/>internet gateway<br/>SPOF"]
    AppTier(["AppTier<br/>注文 API<br/>1 of 2"])
  end
  subgraph Osaka["Osaka<br/>ap-northeast-3"]
    Snap["Snap<br/>スナップショット (大阪)"]
  end
  Internet{{"Internet<br/>インターネット<br/>SPOF"}}
  Dns["Dns<br/>Route 53<br/>SPOF"]
  PayGw["PayGw<br/>payment gateway<br/>SPOF"]
  Checkout[["Checkout<br/>注文確定"]]
  AppTier --> NatA
  NatA --> Igw
  Igw --> Internet
  Internet --> PayGw
  AppTier --> NatB
  NatB --> Igw
  Lb --> AppTier
  AppTier --> Db1
  Checkout --> Dns
  Checkout --> Lb
  Db1 -.->|replica| Db2
  Db1 -.->|backup| Snap
  classDef service fill:#1f2328,stroke:#1f2328,color:#fff
  classDef spof fill:#ffe5e5,stroke:#d1242f,stroke-width:3px,color:#000
  classDef flowspof fill:#fff1db,stroke:#bc6c00,stroke-width:2px,stroke-dasharray:6 4,color:#000
  class Checkout service
  class Internet,Dns,Lb,Igw,PayGw spof
  class NatA,NatB flowspof
  style Tokyo stroke:#d1242f,stroke-width:3px
```

- `Checkout` から `Lb`、`Lb` から `AppTier`、`AppTier` から DB のプライマリ `Db1` へと、リクエストの順につながります。`AppTier` は 2 台の app (`App1`、`App2`) を畳んだ節点で、`1 of 2` はどちらか 1 台があればよいことを示します。2 台がどのゾーンにあるかは、配置の図で見ます。
- `Database` はフェイルオーバーのロールなので畳みません。プライマリの `Db1` と、スタンバイの `Db2` を、それぞれのゾーンに描きます。
- `AppTier` は `Payment` に依存しますが、`AppTier` から `PayGw` への直接の線はありません。app が依存する接続 `PayA` と `PayB` の経路 (`NatA` か `NatB`、`Igw`、`Internet`) を通って届くからです。
- `NatA` と `NatB` は弱い単一障害点です。`Az1` と `Az2` も 2 行目に載りますが、印は付きません。

## 単一障害点

配置の図とネットワークの図は、単一障害点を赤い太線で示し、先頭のコメントに一覧を書きます。アーキテクチャの図の示し方は、[単一障害点の 2 つの強さ](#単一障害点の-2-つの強さ) にあります。

- **定義:** 配置の図ではサービスの、ネットワークの図では接続の、大きさ 1 の最小カットセットに入る基本事象です。`cuts` と同じ計算で、大きさの上限を 1 にしたものです。カットセットは構造関数だけから決まり、数値を読みません。
- **コメント:** `%% single points of failure: ` のあとに、事象の名前を名前順に並べ、それぞれに、その事象で止まるサービスか接続の名前を、名前順に括弧で添えます。なければ `none` です。図に描かない事象 (ネットワークの図のドメインなど) も、コメントには載せます。
- **強調:** 図に描いたものだけに付けます。ノードは `classDef spof` と `class`、`subgraph` は `style`、回線の辺は `linkStyle` で、どれも `stroke:#c00,stroke-width:3px` です。`classDef spof` の行は、単一障害点がなくても書きます。
- フェイルオーバーの切り替え中の停止 (フェイルオーバー項) は、単一障害点に数えません。カットセットにないものだからです。

## 検査

- **スナップショット:** `samples/` のすべてのモデルについて、3 つの図の出力をファイルに固定し、テストで比べます。変えるときは、出力ファイルを更新するコミットで差分を見ます。
- **描画:** スナップショットが Mermaid で描画できることは、テストに含めません。描画にはブラウザか Node の Mermaid が要り、この開発環境では使えないためです。代わりに、ID、ラベルのエスケープ、矢印の書き方を上の規則に固定し、規則ごとにテストします。描画の確認は、Mermaid を表示できる環境 (GitHub の Markdown など) で人が行います。
- **単一障害点:** 一覧が `cuts --max-cut 1` の大きさ 1 のカットセットと一致することを、全サンプルで確かめるテストを持ちます。アーキテクチャの図では、2 行の一覧を合わせたものがサービスと接続のカットセットに一致すること、事象がどちらか 1 行にだけ載ること、弱い事象がサービスを止めないことを確かめます。また、一覧の事象がすべて描かれ、決まった文字 (`SPOF` か `SPOF of ...`) を持つことを確かめます。畳んだメンバーは、ロールの節点の行に名前があることを確かめます。

## 実装で解釈した点

<!-- derived-from #図の作り方の共通の規則 -->

実装 (`crates/infracle-emit/`) が、この文書の書き方から 1 つに決めた点です。ほかの読み方もありえるものは、そう書きます。

**描く順と辺の順**

- 並びは、ファイル、ファイルの中の位置の順で、種類をまたぎます。ドメインの `subgraph`、置いたもの、置かないものが、宣言した順にまじります。`subgraph` の中も同じです。ネットワークの図の例で子のネットワークがコンポーネントより前に並ぶのは、ネットワークを先に宣言しているからです。
- 辺の並びは、配置の図では、点線 `-.-`、縦に積む `~~~` (`subgraph` を閉じる順) です。ネットワークの図では、`---`、回線、経路 (ネットワークの宣言順)、接続 (宣言順) です。例の並びと合っています。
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
- ロールの節点の 3 行目は、`needs` とメンバーの数 (`1 of 2`) か、`replicas` があれば `2 of 3 replicas` と、`spreadOver` があれば `, one per zone` です。フェイルオーバーのロールは節点にしないので、`mode` は書きません。

**単一障害点**

- 基本事象には、数値のあるものも、ないものも入ります。計算は `--basis estimate` の構造です。`--basis sla` で基本事象になるロールは、入りません。
- 常に止まるサービスや接続の空のカットセットは、単一障害点に数えません。

**出力**

- 診断は、エラーのときも警告だけのときも標準エラー出力へ出します。標準出力は、図だけです。
- カットセットが BDD の節点数の上限を超えたときは、図を出さず、終了コード 2 です ([CLI リファレンス](./cli-reference.md#diagram))。
- `&` と `#` はエスケープしません。`label` に `#` と `;` を続けて書くと、Mermaid が文字コードとして読むことがあります。

## 範囲に入れないもの

- 図の配置の調整 (ノードの位置、間隔)。Mermaid に任せます。
- シナリオの適用 (`--scenario` で、止まるものを塗る)。必要になれば、単一障害点の強調と同じ仕組みで足せます。
- 言語サーバー。P5 の残りとして、別に設計します。
- SVG や PNG の出力。Mermaid を描画する道具に任せます。
