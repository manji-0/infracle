---
name: infracle-model
description: Write an infracle model (.infra) of a system and check it with the infracle CLI — availability against an SLO, single points of failure, which zone or component outages a service survives, recovery time and data loss (RTO/RPO), failover safety, network paths, and how many parts an attacker must take over — or generate the model from a Terraform state and compare the two; also writes a report with a Mermaid architecture diagram (request flow left to right, single points of failure marked where they sit), the placement and network views, and the verdicts. Use whenever the user wants to know whether a design meets its SLO, what breaks when a zone or a component fails, where the single points of failure are, whether failover can split-brain, wants an architecture diagram or availability report of a system, or wants to turn a Terraform state or an architecture description into an infracle model, even if they don't say "infracle" or ".infra".
---

# infracle のモデルを書いて検証する

infracle は、システムの構成を `.infra` のモデルに書き、可用性と耐障害性を厳密に計算する CLI です。数値はシミュレーションではなく BDD による厳密な値で、判定は `met`、`unmet`、`not decided` の 3 つです。

この skill の流れは、**構成を聞き取る → モデルを書く → `check` を通す → `verify` で判定を出す → 結果を説明し、直す案を変種で比べる → レポートと構成図を出す** です。

## コマンドの場所

リポジトリの中では、ビルド済みの `target/release/infracle` を使います。ない、または古いときは、ルートで `cargo build --release` を実行します。以下では `infracle` と書きます。

## 1. 構成を聞き取る

モデルに要るのは次のものです。足りないものは利用者に聞くか、仮の値を置いて、仮だと明示します。利用者が出していない数値 (リージョンの障害の頻度など) を置いたら、その値を変えると判定が変わるかを `verify` で確かめて、答えに書きます。

- **障害ドメイン:** リージョン、ゾーン、ラック。同じゾーンの部品は一緒に止まります。共通原因を見落とさないことが、このツールの要点です。
- **部品 (`Component`):** VM、DB、LB、NAT など。どのドメインに置くか (`in`)、どのロールを果たすか (`fulfils`)。
- **ロール (`Role`):** 部品の集まりが果たす役割。必要な台数 (`needs`)、フェイルオーバーか (`mode: "failover"`)。データを複数のメンバーに複製し、一部に届けば読み書きできるリング (Loki や Cortex の ingester、Cassandra) か。
- **サービス (`Service`):** 利用者に見える機能。目標 (`slo`、`rto`、`rpo`、`maxOutages`) と、依存するロール (`requires`)。
- **数値:** 部品とドメインの `mtbf` と `mttr` (推奨)、または `estimate`、ベンダー契約の `sla`。
- **問い:** 「ゾーン 1 つが落ちても動くか」「どの 1 台が単一障害点か」などを、検査にします (下の表)。

## 2. モデルを書く

雛形が `assets/starter.infra` にあります。2 ゾーン、web 層、フェイルオーバーの DB、サービス 1 つ、シナリオ、性質を持ちます。`check` は `ok` で、`verify` はすべての判定を出します。`tolerates(Shop, 1)` だけは、単一障害点 (`Lb` と `Tokyo`) を見せるために、わざと unmet にしてあります。これを写して名前と数値を直すのが早道です。雛形の数値は置き場所を示すための値で、根拠はありません。利用者の数値で置き換え、置き換えられないものは仮定として扱います。

書くときの規則のうち、間違えやすいものです。

- 宣言は `const <Id>: <Type> = { field: value, ... }` です。型注釈と `label` は必須です。
- 時間は `45m`、`720h`、`30d` のように、引用符なしで単位を付けます。百分率は `99.95` です。
- `type`、`scope`、`mode`、`replication` の値は文字列 (`"vm"`、`"failover"`) です。
- 関係は主語の項目に書きます (`fulfils: primary(Database)`、`requires: [Database, soft(Cache)]`)。
- 名前の前方参照はできます。
- 複製のリングは `replicas` で書きます。「複製 3 つのうち 2 つに書ければよい」は `replicas: 3, needs: 2` で、ゾーンごとに 1 つずつ置くなら `spreadOver: "zone"` を足します。`replicas` なしの `needs: 2` は「メンバーのうち 2 台」なので、別々のゾーンの 2 台を失っても稼働と出ます。警告は出ません (`docs/replicas.md`)。書き出し前のデータの損失を見るなら `replication: "sync"` を足し、書き出し先 (S3 など) に `backsUp` と `backupInterval` (書き出しの間隔) を書きます。
- 止まってしばらくしてから効く依存は `soft(X, 1h)` で書きます (compactor のインデックスの鮮度、ディスクが埋まるまでのオブジェクトストレージへの書き出し)。`X` が止まると縮退、1h より長く止まると停止です。止まった長さは事象の `maxRepair` で決まり、`maxRepair` のない事象 (ゾーン、マネージドサービス) は長い停止に数えます。`soft(X)` で書くとずっと縮退のまま、hard で書くと数分の再起動も停止に数えます (`docs/delayed.md`)。

型、項目、関係の全体は `docs/language-reference.md` にあります。書いていて迷ったら、その節を読みます。AWS、GCP、Cloudflare の既定値の型は `infracle presets` で見られます。

### 検査の選び方

| 利用者の問い | 書くもの |
|---|---|
| SLO を満たすか | サービスに `slo` (と `window`) を書く。検査の呼び出しは要らない |
| 年に何回止まるか | サービスに `maxOutages` |
| このシナリオで動くか | `Scenario` と `survives(Service, Scenario)` |
| 任意の n 個の故障に耐えるか | `tolerates(Service, n)`。ゾーンだけ数えるなら `.over("zone")` |
| 縮退せずに動くか | `.fullyUp()` を付ける |
| RTO 以内に戻るか | サービスに `rto`、部品に `maxRepair`、`meetsRto(Service, Scenario)` |
| 失うデータは RPO 以内か | サービスに `rpo`、ロールに `replication`、`meetsRpo(Service, Scenario)` |
| フェイルオーバーで書き込み先が 2 つにならないか | `Property` で `singleActive(Role)` |
| 修理なしで戻るか | `Property` で `recovers(Service)` |
| 通信はどこを通るか | `Network`、`Flow`、経路表 `routes`。`infracle paths` |
| 何台乗っ取られると届くか | `Firewall`、`guardedBy`、`resistsCompromise(Target, n)` |

ネットワークは `docs/network.md`、侵害は `docs/compromise.md`、RTO は `docs/rto.md`、RPO と破損は `docs/rpo.md` と `docs/corruption.md`、性質は `docs/temporal.md` に、設計と例があります。

### 複数ファイルと変種

- ディレクトリを 1 つのモデルにするには、そこに `MODEL` という名前のファイル (中身は説明だけ) を置きます。ないディレクトリを渡すとエラーです。
- 直す案を比べるときは、もとを書き換えずに変種を作ります。`extends "./base.infra"` と書き、`override const X: T = {...}` と `delete X` で差分だけを書きます (`docs/variants.md`)。もとと変種の `verify` を並べると、案の効果が数値で見えます。

## 3. `check` を通す

```sh
infracle check model.infra
```

最後に `ok` が出るまで直します。診断は `path:line:col: severity[Code]: message` の形です。エラーがあると、ほかのコマンドは計算しません。よく出るものです。

- `UnknownReference`: 名前の綴り違いか、宣言していない。
- `InvalidClause`: 値の型違い (時間を引用符で囲んだ、文字列に引用符がない)、同じ項目を 2 回。
- `UnknownClause`: その型にない項目。
- `OrphanComponent`: どのロールにも入らない部品。
- `MissingField`: `label` など必須の項目がない。

コードの一覧と条件は `docs/language-reference.md` の「診断」にあります。

## 4. `verify` で判定を出す

```sh
infracle verify model.infra            # 既定は --basis estimate
infracle verify --basis sla model.infra
```

`verify` は `avail`、`cuts`、`impact` と、すべての検査と性質の判定を出します。一部だけ見たいときは `avail` (稼働率と SLO)、`cuts` (最小カットセット)、`impact` (事象ごとの影響と重要度) を使います。

終了コードは、0 がすべて met、1 が unmet かエラーがある、2 が unmet はなく not decided がある、です。

### 出力の読み方

- `availability (exact)`: 構造から求めた厳密な稼働率です。
- `switchover term` と `avail. with switchover`: フェイルオーバーの切り替えで止まる分を引いた値です。SLO の判定はこちらを使います。
- `slo ...: met/unmet`: 想定停止時間 (`expected downtime`) と、期間の予算 (`budget`) を比べた結果です。
- `minimal cut sets`: 同時に止まるとサービスが止まる、最小の事象の組です。大きさ 1 の組 (`{Lb}`) が単一障害点です。
- `importance (Birnbaum)`: どの事象を良くすると稼働率が最も上がるかの順です。
- `blast radius`: 事象 1 つが止まったとき、止まるサービスと縮退するサービスです。
- 検査の `unmet` には反例 (`counterexample {Az1}`) と、その宣言の位置が付きます。

### `not decided` の扱い

`not decided` は「満たす」ではありません。数値の欠けか、計算の上限が理由で、括弧の中に書かれます。met とみなして報告しないでください。

- `FailoverRateMissing`、`RateMissing`: 頻度を出すには、ドメインと部品に `mtbf` と `mttr` が要ります。`estimate` だけでは稼働率は出ても、停止の回数とフェイルオーバー項は出ません。
- `no figure for ...`: その基底で使える数値がない。`--basis sla` は `sla` しか読まないので、`sla` のない部品とドメインは数値なしです。
- 上限 (`--bdd-nodes`、`--state-cap`) に当たったときは、上限を上げて再実行できます。

## 5. 結果を説明し、直す

利用者には次の順で伝えます。

1. 判定の一覧 (何が met、unmet、not decided か)。
2. unmet の理由。反例やカットセットの具体的な部品で説明します (「`Az1` が落ちると DB の 2 台がともに止まる。2 台が同じゾーンにあるため」)。
3. 直す案。変種で案を書き、`verify` を流して効果を数値で示します。
4. 仮に置いた数値。仮の数値に判定が依存するなら、そう書きます。

数値はツールの出力をそのまま引用します。暗算や推測で稼働率を書きません。

## 6. レポートと構成図を出す

利用者が構成図やレポートを求めたとき、または結果を誰かに渡すときは、`scripts/report.sh` を使います。

```sh
.claude/skills/infracle-model/scripts/report.sh <model> <出力先> [verify のフラグ]
```

出力先には次のファイルができます。

- `report.md`: 判定の一覧、構成図 (アーキテクチャの図)、確かめ用の配置の図とネットワークの図 (ネットワークを持つモデルだけ)、接続の経路 (接続を持つモデルだけ)、`verify` の全出力。構成図は Mermaid の囲みなので、GitHub や VS Code でそのまま図として表示されます。
- `architecture.mmd`、`placement.mmd`、`network.mmd`: 構成図だけのファイル。
- `verify.txt`、`check.txt`、`paths.txt`: コマンドの出力そのもの。

`report.md` の先頭の `<!-- summary: ... -->` の行は、読み手向けの説明に置き換えます。内容は手順 5 で利用者に伝えたもの (判定の要約、unmet の理由、直す案、仮定) です。表や数値は `verify.txt` から引用します。

直す案を比べたときは、もとと案のそれぞれでスクリプトを流し、出力先を分けます (`report/base`、`report/fix-a`)。

- **構成図の読み方:** `report.md` の最初の構成図は `infracle diagram --view architecture` の出力で、レビューや資料にそのまま使えます。
  - **並び:** 左から右へ、リクエストの通り道の順です。ドメイン (リージョン、ゾーン) の箱の中に、止まりうる部品を置きます。
  - **ロール:** メンバーが 2 つ以上のロールは、角丸の 1 つの節点に畳み、`2 of 3` や `2 of 3 replicas, one per zone` と要る数を書きます。メンバーがどのゾーンにあるかは描かないので、配置の図で見ます。フェイルオーバーのロールだけは畳まず、プライマリとスタンバイを置いたゾーンに描きます。畳んだメンバーが単一障害点なら、節点に `SPOF: IngA0` と書きます。
  - **線:** 依存する側から依存される側 (畳んだロールなら節点) へ引きます。フェイルオーバーのロールへの線は、プライマリへ引きます。接続への依存は、経路 (NAT、ゲートウェイ、インターネット) を通る線になります。ほかの実線で届く実線は省きます。
  - **点線:** 点線は、複製 (`replica`)、バックアップ (`backup`)、soft の依存 (`soft`) です。
  - **単一障害点:** 赤い塗りと `SPOF` の文字は、1 つでサービスを止めるもの (先頭の 1 行目のコメント) です。橙の破線と `SPOF of PayA` の文字は、依存される接続だけを止めるもの (2 行目) です。ゾーンごとの NAT のように、ほかの経路がサービスを支えています。直す対象は赤いほうです。
  - **確かめ用の図:** 配置の図は、何がどのドメインにあるかだけを描きます。部品の箱に `fulfils AppTier` と所属するロールを書き、線は引きません。ネットワークの図は回線、経路、接続を描きます。モデルが意図どおりかを確かめるときに見ます。
  - **規則:** 作り方の規則は `docs/diagram.md` にあります。
- **図で LB と app が横に並ぶとき:** サービスが `requires: [Ingress, AppTier, Database]` のように、全部のロールに直接依存しているためです。図は宣言どおりに描くので、利用者に、モデルを通り道の順 (`Ingress requires: [AppTier]`、`AppTier requires: [Database]`) に書き直すことを提案します。hard 依存はすべて AND なので、`verify` の判定と数値は変わりません。変わるのは、`meetsRto` の説明に出る経路だけです。書き直したら、`verify` を流し直して確かめます。
- **清書を頼まれたとき:** 図の配置 (ノードの位置、間隔) は Mermaid 任せです。見た目を整え直すときも、部品、線、単一障害点の印は `architecture.mmd` のとおりに残します。図だけを見やすくするために部品を足したり、線を省いて依存を変えたりしません。
- **画像が要るとき:** Mermaid の図を SVG や PNG にするには `@mermaid-js/mermaid-cli` が要ります。`npx -y @mermaid-js/mermaid-cli -i architecture.mmd -o architecture.svg` で作れますが、パッケージとブラウザをダウンロードします。利用者が画像を求めたときだけ、ダウンロードしてよいかを聞いてから使います。
- スクリプトは、モデルに誤りがあれば何も書かずに終了コード 1 で終わります。先に `check` を通します。

## Terraform の state から始める

```sh
mkdir -p model
terraform show -json | infracle import terraform - -o model/generated.infra
```

- 生成されるのは骨組みです。state には数値、サービス、接続、シナリオがないので、それらは手で `model/intent.infra` に書きます。1 行目は `extends "./generated.infra"` です。`MODEL` ファイルは置かず、コマンドには `model/intent.infra` を渡します。手本は `samples/terraform-flow/`、流れの全体は `docs/terraform-flow.md` です。
- `generated.infra` は直接編集しません。生成した宣言に数値を足すなど、変えるときは `intent.infra` に `override const X: T = { ... }` で本体を丸ごと書き直します。生成した宣言の `delete X` は使いません。取り除いたリソースを `drift` が `DriftUnmodeled` として出し続け、CI が落ちるからです。
- 転送先 (`forwardsTo`) を持つロードバランサー (`aws_lb`、GCP の転送ルール) には、生成器が入口のロール `<名前>Entry` を書き、ロードバランサーは転送先に `requires` を持ちます。転送先が state から読めないロードバランサーには、どちらも書きません。サービスは、そのロードバランサーへの接続に加えて入口のロールに依存させます (`requires: [UserIn, LbAlbEntry]`)。接続だけに依存させると、後ろが全部止まってもサービスは生きると判定されます。ロードバランサーを `override` するときは、生成した `requires` と `fulfils` も書き写します (`docs/terraform.md` の「入口と転送先」)。
- state が変わったら、同じコマンドで `generated.infra` を書き直します。手の変更は `intent.infra` にあるので残ります。そのあと `infracle check model/intent.infra` と `infracle drift model/intent.infra -` (state は標準入力) を実行します。`override` が古くなれば、`drift` が `intent.infra` の位置で出します。
- state はディスクに書かず、標準入力で渡します。秘密を含むからです。
- `-o` は、生成が成功したときだけ書きます。`> generated.infra` で受けると、失敗したときにファイルが空になるので使いません。
- CI での検査は、`import terraform <state> -o model/generated.infra --check` (生成し直すと変わるなら 1)、`drift`、`verify` の 3 つです。
- 末尾の `// note:` と `// not modeled:` の行は、写さなかったものです。利用者に伝えます。
- 対応するリソースは `docs/terraform.md` (AWS、GCP) と `docs/cloudflare.md` にあります。

## そのほかのコマンド

- `infracle paths <model>`: 接続ごとの経路。
- `infracle compromise <model>`: 最小侵害集合。
- `infracle diagram [--view placement|network|architecture] <model>`: Mermaid の構成図だけを標準出力へ。単一障害点に印が付きます。
- フラグと出力の形の全体は `docs/cli-reference.md` にあります。
