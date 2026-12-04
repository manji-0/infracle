# Terraform からの生成と食い違いの検査

<!-- constrained-by ./network.md#経路の選び方 -->
<!-- constrained-by ./language-reference.md#型と宣言 -->

この文書は、Terraform の state から infracle のモデルを生成するコマンドと、モデルと state の食い違いを検査するコマンドを定めます。

## 問い

- 実際に作った構成から、配置、ネットワーク、経路、冗長構成を、手で写さずにモデルにできるか。
- 手で書き足したモデルが、そのあと変わった実際の構成と食い違っていないか。

検査が正しくても、検査するモデルが実際の構成と違えば、結果は安心材料になりません。生成で書く手間を減らし、食い違いの検査でモデルを実際の構成に縛ります。

## 入力は state にする

入力は、`terraform show -json` が state について出す JSON です。`plan` の JSON は 1 段目では読みません。

`plan` では、参照先の ID がすべて「適用後に決まる」値です。結び付きは、設定の式の `references` からしか分かりません。ところが `for_each` の添字が落ちます。[試作の構成](../prototype/terraform/shop.tf) で確かめた例を挙げます。

```hcl
resource "aws_nat_gateway" "nat" {
  for_each  = local.azs
  subnet_id = aws_subnet.public[each.key].id
}
```

この式の `references` は `["aws_subnet.public", "each.key"]` です。`nat["a"]` が `public["a"]` に置かれることは、式を評価しないと分かりません。「同じ添字どうしを結ぶ」という推測は、`local` の対応表やモジュールを経由すると外れます。推測で作った配置は、ゾーンの共有を誤って示すので、使いません。

state では、すべての参照が ID の値で入っています。ID で結べば、推測は要りません。設計の段階のモデルは、これまでどおり手で書きます。適用したあとに、生成と食い違いの検査で実際の構成と照らします。

## コマンド

| コマンド | 入力 | 出力 |
|---|---|---|
| `infracle import terraform STATE_JSON` | `terraform show -json` の出力 | 生成した `.infra` を標準出力へ |
| `infracle drift MODEL STATE_JSON` | モデルのファイルかディレクトリと、state の JSON | 食い違いの診断。なければ終了コード 0、あれば 1 |

使い方は次の流れです。

1. `terraform show -json > state.json` で state を書き出します。
2. `infracle import terraform state.json > model/generated.infra` で骨組みを生成します。
3. 同じディレクトリに手で別のファイルを書きます。数値 (`mtbf`、`estimate` など)、サービス、接続、シナリオ、検査を書きます。生成したファイルも、自由に直して構いません。
4. 構成を変えるたびに `infracle drift model state.json` を実行します。食い違いがあれば、モデルを直します。

生成は 1 度きりの骨組みです。再生成で手の変更を上書きしないよう、生成し直すのではなく、食い違いの検査で追従させます。

## 言語への追加

| 追加 | 付く型 | 値 | 意味 |
|---|---|---|---|
| 項目 `terraform` | `Network`、`Link`、`Component`、`Role` | 文字列 | この宣言が写す Terraform のリソースのアドレス。`drift` だけが読む |
| 文字列のエスケープ `\"` と `\\` | | | アドレス `aws_subnet.private["a"]` をそのまま書くため |

```ts
const SubnetPrivateA: Network = { label: "private (1a)", in: ApNortheast1a, partOf: VpcShop,
  routes: { default: NatGatewayNatA }, terraform: "aws_subnet.private[\"a\"]" }
```

- 同じアドレスを 2 つの宣言に書くとエラー `InvalidClause` です。ただし、Multi-AZ の RDS のメンバーのように、1 つのリソースを複数の宣言に分けて写すものは、ロールにだけアドレスを書きます。
- `terraform` のない宣言は、手で書いたものとして `drift` が読みません。

## 対応表 (T1、AWS)

<!-- constrained-by ./network.md#言語への追加 -->

| Terraform のリソース | 生成する宣言 | 読む属性 |
|---|---|---|
| (リソースの `region`) | `Region` | `region` |
| (サブネットとインスタンスの `availability_zone`) | `Zone`、`in` は `Region` | `availability_zone` |
| `aws_vpc` | `Network`、`in` はリージョン | `region` |
| `aws_subnet` | `Network`、`in` はゾーン、`partOf` は VPC、`routes` は関連付けた経路表 | `availability_zone`、`vpc_id` |
| `aws_route_table`、`aws_route`、`aws_route_table_association` | サブネットの `routes` に畳み込む | `route`、`destination_cidr_block`、各ターゲットの ID |
| `aws_internet_gateway` | `Component`、`in` はリージョン、`attaches` は VPC と `Internet` | `vpc_id` |
| (インターネットゲートウェイへの経路を持つサブネット) | `Internet` の `routes` に、そのサブネットをキーとして加える | |
| `aws_nat_gateway` | `Component`、`in` は置いたサブネットのゾーン、`attaches` はそのサブネット | `subnet_id` |
| `aws_eip`、`aws_lb_listener` | 何も作らない。NAT のアドレスとリスナーは、単独では故障しない | |
| `aws_instance` | `Component`、`in` はゾーン、`attaches` はサブネット | `availability_zone`、`subnet_id` |
| `aws_lb` | `Component`、`in` はリージョン、`attaches` はサブネット | `subnets` |
| `aws_lb_target_group` と `aws_lb_target_group_attachment` | ロール (`needs: 1`)。対象のインスタンスが `fulfils` する | `target_group_arn`、`target_id` |
| `aws_db_instance` (`multi_az = false`) | `Component`、`in` はゾーン、`attaches` はそのゾーンのサブネット | `availability_zone`、`db_subnet_group_name` |
| `aws_db_instance` (`multi_az = true`) | フェイルオーバーのロールと、プライマリとスタンバイの 2 つのメンバー | 同上 |
| `aws_db_subnet_group` | RDS の `attaches` に畳み込む | `subnet_ids` |

型は、[N2](./network.md#段階) の `aws` モジュールの組み込みの型があればそれを使います。

| Terraform のリソース | 書く型 |
|---|---|
| `aws_vpc` | `Vpc` |
| `aws_subnet` | `Subnet` |
| `aws_internet_gateway` | `InternetGateway` |
| `aws_nat_gateway` | `NatGateway` |
| `aws_instance` | `Ec2Instance` |
| `aws_db_instance` (`multi_az` が真) | `RdsMultiAz` (メンバーは `Component` と `type: "rdbms"`) |
| `aws_db_instance` (`multi_az` が偽か未設定) | `RdsSingleAz` |
| `aws_lb` | `Component` と `type: "lb"`。`ElbSingleAz` は 1 つのゾーンに置く型で、ロードバランサーはリージョンに置くため使わない |
| `aws_lb_target_group` | `Role` (`needs: 1`)。`ElbMultiAz` はロードバランサー全体のロールで、ターゲットグループとは別のもの |
| リージョン、ゾーン、`Internet` | `Region`、`Zone`、`Network` |

組み込みの型は、`type` や `mode` を型から入れるので、生成する宣言はそれを書きません。型を使う宣言だけを、先頭の `import { ... } from "aws"` に並べます。

### 決めた点

- **経路のキー:** 1 段目で写すのは、宛先 `0.0.0.0/0` の経路 (キー `default`) と、ターゲットがインターネットゲートウェイか NAT ゲートウェイのものだけです。ほかの経路は写さず、`// note:` に残します。ほかの宛先の CIDR とネットワークの対応は、ハイブリッド接続と一緒に T2 で決めます。VPC 内のローカル経路は、`partOf` が表します。
- **関連付けのないサブネット:** VPC のメインの経路表は、Terraform が管理しなければ state にありません。そのサブネットには `routes` を書かず、`// note:` に残します。
- **スタンバイのゾーン:** state には、Multi-AZ の RDS のスタンバイのゾーンがありません。サブネットグループのゾーンが 2 つなら、プライマリでない方をスタンバイのゾーンにします。3 つ以上なら、スタンバイの `in` を書かず、`// note:` に残します。
- **RDS のメンバーの `attaches`:** 自分のゾーンのサブネットだけにします。両方のサブネットにつなぐと、スタンバイへの接続が始点のサブネットの中で完結し、ゾーン 1c の故障が見えなくなります。試作で実際にこの誤りが出たので、規則にしました。
- **ターゲットグループ:** ロードバランサーが振り分けるインスタンスの集まりを、ロールにします。Auto Scaling が作るインスタンスは state にないので、そのグループのメンバーは空になり、`EmptyRole` の診断で気づけます。
- **`Internet`:** インターネットゲートウェイがあれば、ネットワーク `Internet` を 1 つ作ります。数値は書きません。数値のないネットワークは、自分だけでは止まらないものとして数えます ([network.md](./network.md#言語への追加))。インターネットの稼働率を数えたければ、`estimate` を書き足します。
- **数値を作らない:** `mtbf`、`mttr`、`estimate`、`sla` は生成しません。`sla` は、組み込みの型を使えば型から入ります。
- **名前:** アドレスから作ります。`aws_subnet.private["a"]` は `SubnetPrivateA` です。モジュールの名前は前に付けます。重なれば、末尾に番号を付けます。
- **写さないリソース:** 対応表にない管理対象のリソースは、末尾に `// not modeled: <アドレス> (<型>)` として並べます。データソースは並べません。

## 食い違いの検査

`drift` は、`terraform` を持つ宣言ごとに、生成の規則が state から作る値と、モデルの値を比べます。比べるのは、生成の規則が作る項目だけです。

| 診断 | 重さ | 条件 |
|---|---|---|
| `DriftMissing` | エラー | `terraform` のアドレスのリソースが state にない |
| `DriftMismatch` | エラー | 比べる項目の値が違う。メッセージは、項目、モデルの値、state の値 |
| `DriftKind` | エラー | 宣言の型が、そのリソースから作る型と合わない。例は、Multi-AZ を外した RDS を `RdsMultiAz` のロールで書いている場合 |
| `DriftUnmodeled` | 警告 | 対応表にあるリソースが state にあるのに、どの宣言の `terraform` にもない |

- 参照は、名前ではなくアドレスで比べます。`attaches: [SubnetPrivateA]` は、`SubnetPrivateA` の `terraform` のアドレスに置き換えて比べます。宣言の名前を変えても、食い違いになりません。
- 比べる項目は、`in`、`partOf`、`attaches`、`routes`、ロールのメンバーのゾーンの集合、型 (Multi-AZ かどうか) です。
- `routes` は、写した経路 (キー `default` とその宛先) だけを比べます。手で足したキー (`OnPrem` など) は比べません。
- 手で足した項目 (数値、`requires`、`fulfils` の手書きのロールなど) は比べません。
- `drift` は検査と同じくモデル全体を読み込み、モデルにエラーがあれば先にそれを出して止まります。

## 例で確かめる値

<!-- constrained-by #対応表-t1aws -->

[試作](../prototype/terraform/tf_import.py) は、[shop.tf](../prototype/terraform/shop.tf) の state から生成します。state は、AWS のアカウントを使わずに作りました。`terraform plan -refresh=false` の本物の出力に、[make_state.py](../prototype/terraform/make_state.py) が ID と参照を埋めたものです。

生成したモデルに、手で書いた接続を足すと、`check` はエラーも警告もなく通りました。`paths` は次のとおりです。

```text
UserIn  利用者 → ALB
  Internet -> InternetGatewayIgw -> VpcShop -> local(VpcShop) -> SubnetPublicA
  Internet -> InternetGatewayIgw -> VpcShop -> local(VpcShop) -> SubnetPublicC
PayA  app (1a) → 決済
  SubnetPrivateA -> NatGatewayNatA -> SubnetPublicA -> InternetGatewayIgw -> Internet
ToDbA  app (1a) → DB standby
  SubnetPrivateA -> local(VpcShop) -> SubnetPrivateC
```

- `PayA` の最小カットセットは {ApNortheast1}、{ApNortheast1a}、{InternetGatewayIgw}、{NatGatewayNatA} です。手で書いた `shop-network.infra` の `PayA` と同じ形です。
- インターネットから `InstanceAppA` への接続は `Unreachable` です。`Internet` の経路表のキーは、インターネットゲートウェイへの経路を持つパブリックサブネットだけだからです。
- VPN ゲートウェイへの経路 `192.168.0.0/16` は、写さずに `// note:` に残ります。`aws_vpn_connection`、`aws_vpn_gateway`、`aws_customer_gateway`、`aws_dx_connection` は `// not modeled:` に並びます。

実装は、この生成結果 (宣言の集合と note の並び) と `paths` の出力を再現するテストを持ちます。`drift` は、state を次のように書き換えて、それぞれちょうど 1 つの診断が出ることを確かめます。

| state の書き換え | 診断 |
|---|---|
| `aws_nat_gateway.nat["a"]` を消す | `DriftMissing` |
| `aws_route.private_default["a"]` のターゲットを `nat["c"]` にする | `DriftMismatch` (`routes`) |
| `aws_instance.app["a"]` のサブネットを `private["c"]` にし、ゾーンを 1c にする | `DriftMismatch` (`in` と `attaches`) |
| `aws_db_instance.orders` の `multi_az` を `false` にする | `DriftKind` |
| `aws_instance` を 1 つ足す | `DriftUnmodeled` |

インスタンスのサブネットとゾーンを変えると、項目は 2 つ違います。診断は、宣言ごとに 1 つにまとめ、違う項目を並べます。

## T1 で解釈した点

<!-- constrained-by #対応表-t1aws -->
<!-- constrained-by #食い違いの検査 -->

この文書が定めていなかったり、試作と食い違ったりした点を、T1 の実装で次のように読みました。迷ったところは、保守的な読みにしました。

**入力**

- `terraform show -json` の出力は、`format_version` を持つ JSON のオブジェクトとして読みます。`planned_values` か `resource_changes` があれば、`plan` の JSON とみなし、理由を出して終了コード 1 にします。`values` がなければ、リソースのない state です。
- 読むのは管理対象のリソース (`mode` が `managed`) だけです。`child_modules` は再帰して読みます。`index` は文字列でも整数でも受け取ります。
- 値は文字列、真偽値、その並び、入れ子のブロックだけを読みます。数値と `null` の属性は、ないものとして読みます。写す属性に数値はありません。
- `region` は、リソースの `region` 属性だけから読み、ARN などからは補いません。`region` や `availability_zone` のような、規則に要る属性のないリソースは、アドレスと属性名を挙げてエラーにします (終了コード 1、標準出力は空)。`region` を持たない provider の state は、このエラーになります。

**言語**

- 文字列のエスケープは、`\"` と `\\` だけです。ほかのバックスラッシュは、これまでどおり文字のままです。既存の文字列の意味を変えないためです。
- 同じアドレスの 2 つ目の宣言に `InvalidClause` を出し、その宣言は `terraform` を持たないものとして扱います。診断の位置は、2 つ目の値です。

**生成**

- 対応表の「`Network`」「`Component`」は、上の表の組み込みの型で書きます。`label` は、アドレスをそのまま (エスケープして) 書きます。人が読む名前に直して構いません。`drift` は `label` を読みません。
- `RdsMultiAz` には、型が検査に要る `switchover: 120s` と `replication: "sync"` を書きます。state にない値で、AWS が文書にしているフェイルオーバーの 60 から 120 秒と、同期の複製に合わせました。120 秒は典型の値で、上限ではありません。`meetsRto` はこれを上限として読むので、生成は `// note:` で、信頼できる上限に書き換えるよう促します。「数値を作らない」の対象の `mtbf`、`mttr`、`estimate`、`sla` とは別で、`drift` は読みません。
- Multi-AZ の RDS のスタンバイのゾーンは、サブネットグループのゾーンのうち、プライマリでないものがちょうど 1 つのときだけ書きます。0 個でも 2 個以上でも、スタンバイの `in` は書かず `// note:` に残します。メンバーの名前は、ロールの名前に `Primary` と `Standby` を付けたものです。
- 経路は、経路表の `route` ブロックと、別のリソースの `aws_route` の両方から読みます。ターゲットは `gateway_id`、`nat_gateway_id`、`transit_gateway_id`、`vpc_peering_connection_id`、`network_interface_id` を見て、インターネットゲートウェイと NAT ゲートウェイだけを写します。ほかのターゲットは `// note:` に「not modeled yet」と残します。宛先が `0.0.0.0/0` でないもの (IPv6 の `::/0` を含む) と、2 つ目の `0.0.0.0/0` も `// note:` に残します。
- 経路表が state にないときは `// note:` に残します (別のリソースの `aws_route` があれば、それは読みます)。経路のターゲットが state にないときは、`// note:` に残して、その経路は写しません。state に参照先がないからといって、エラーにはしません。
- `aws_eip`、`aws_lb_listener` と、畳み込む型 (経路表、経路、関連付け、ターゲットグループのアタッチメント、サブネットグループ) は、対応表が「何も作らない」か「畳み込む」としているので、`// not modeled:` に並べません。`// not modeled:` は、対応表に型のないリソースだけで、state の順です。
- 宣言の順は、リージョン、ゾーン、`Internet`、そして対応表の型の順 (VPC、サブネット、インターネットゲートウェイ、NAT ゲートウェイ、ターゲットグループ、インスタンス、ロードバランサー、データベース) で、同じ型の中では state の順です。
- 名前は、モジュールの名前、型 (`aws_` を除く)、リソースの名前、添字の順に、英数字以外で区切った語をキャメルケースで並べます。組み込みの型の名前とプリセットの名前は、使い切ったものとして扱い、重なれば番号 (2 から) を付けます。識別子の先頭にできない名前には `_` を前に付けます。英数字以外の文字 (日本語など) は区切りとして落ち、語が残らなければ名前に入りません。

**食い違いの検査**

- ゾーンとリージョンにはアドレスがないので、ラベルで同じものとみなします。`Zone` の `label` が AWS のゾーン名 (`ap-northeast-1a`) と同じなら、そのゾーンです。生成したファイルはそう書きます。`label` を変えた手書きのゾーンは、`in` の食い違いとして出ます。`in` は、リージョンとゾーンの宣言だけを比べ、ラックなど、ほかの階層の宣言は手で足したものとして読みません。
- 比べる値は集合です。`attaches` や `in` の順と重なりは、食い違いにしません。
- アドレスを持たない宣言への参照 (`Internet` や、手で書いたネットワークなど) は、比べません。アドレスで置き換えられないからです。state の側も、対応表の型のうち、どの宣言の `terraform` にも書かれていないリソースへの参照は比べません。そのリソースは `DriftUnmodeled` が 1 つで言い表すので、参照した側 (その NAT ゲートウェイやロードバランサー) に食い違いを重ねないためです。
- モデルが state にないアドレスを参照しているとき、その参照は比べません。リソースがないことは、その宣言の `DriftMissing` が 1 つで言い表しているので、参照した側に食い違いを重ねません。例の `nat["a"]` を消す書き換えが 1 つの診断になるのは、このためです。
- `DriftKind` の「型」は、宣言が写すものの種類 (ネットワーク、回線、コンポーネント、ロール) です。型の名前ではありません。`Ec2Instance` を `Component` に書き換えても、型を継ぐ別の型を使っても、食い違いにはしません。`DriftKind` が出た宣言は、項目を比べません。
- ロールのメンバーのゾーンは、state がメンバーを持つロール (Multi-AZ の RDS) についてだけ比べます。モデルのメンバーのうち `terraform` を持たないものだけを数えます。`terraform` を持つメンバー (ターゲットグループのインスタンス) は、自分の宣言で比べます。`fulfils` は比べません。
- `DriftUnmodeled` は、宣言を作る型のリソースだけが対象です。畳み込む型や、何も作らない型 (`aws_route_table`、`aws_eip` など) は、モデルに宣言がなくて当然だからです。このリソースには、モデルの中の位置がないので、診断の位置は state のファイルです。
- 終了コードは、診断が `DriftUnmodeled` の警告だけでも 1 です。「食い違いがあれば 1」と読み、警告かどうかでは分けません。`check` の警告は、終了コードに数えません。
- `drift` の出力は、`bounds:` の行、`check` の診断、食い違いの診断の順です。食い違いがなければ、空行と `ok` で終わります。

**サンプルとテスト**

- [samples/terraform](../samples/terraform/) は、生成したファイル (`generated.infra`) と手で書いたファイル (`intent.infra`) の 2 つで 1 つのモデルです。2 つを 1 ファイルずつ読むと、`intent.infra` は宣言のない参照でエラーになります。ディレクトリに `MODEL` というファイルを置くと、サンプルを走査するテストは、その `.infra` をまとめて 1 つのモデルとして読みます。
- 試作の出力との比較は、型の名前、`label`、`terraform` を除いた宣言の集合で行います。試作は根の型を書き、アドレスを `label` に使い、`terraform` を書かないためです。比べるのは、種類、`type`、`in`、`partOf`、`attaches`、`routes`、`fulfils`、`needs`、`switchover`、`replication` と、`// note:`、`// not modeled:` の行です。

## 段階

1. **T1 (実装済み):** 上の対応表、`import terraform`、`drift`、`terraform` の項目、文字列のエスケープ。
2. **T2 ハイブリッドとリージョン間:** VPN ゲートウェイ、Site-to-Site VPN、Direct Connect、Transit Gateway、VPC ピアリング。宛先の CIDR をネットワークに対応させる規則を、ここで決めます。
3. **T3 GCP:** `google_compute_network`、`google_compute_subnetwork`、`google_compute_router_nat` など。
4. **T4 `plan` の読み込み:** 式を評価せずに参照を確定できる場合 (添字のない参照、`count.index` と `each.key` だけの添字) に限って、適用前の構成も読みます。確定できない参照はエラーにします。

## 範囲に入れないもの

- HCL の読み込みと式の評価。Terraform 自身が評価した state を読みます。
- Auto Scaling グループのインスタンス、ECS のタスクなど、state にない実行時の実体。
- セキュリティグループ、ネットワーク ACL ([network.md](./network.md#範囲に入れないもの) と同じ)。
- 生成し直したときの、手の変更とのマージ。`drift` で追従させます。
