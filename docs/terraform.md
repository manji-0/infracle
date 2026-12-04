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

型は、[N2](./network.md#段階) の組み込みの型があればそれを使います (`Vpc`、`Subnet`、`NatGateway`、`Ec2Instance`、`RdsMultiAz` など)。なければ、根の型 (`Network`、`Component`、`Role`) と `type` の文字列を使います。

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

## 段階

1. **T1:** 上の対応表、`import terraform`、`drift`、`terraform` の項目、文字列のエスケープ。
2. **T2 ハイブリッドとリージョン間:** VPN ゲートウェイ、Site-to-Site VPN、Direct Connect、Transit Gateway、VPC ピアリング。宛先の CIDR をネットワークに対応させる規則を、ここで決めます。
3. **T3 GCP:** `google_compute_network`、`google_compute_subnetwork`、`google_compute_router_nat` など。
4. **T4 `plan` の読み込み:** 式を評価せずに参照を確定できる場合 (添字のない参照、`count.index` と `each.key` だけの添字) に限って、適用前の構成も読みます。確定できない参照はエラーにします。

## 範囲に入れないもの

- HCL の読み込みと式の評価。Terraform 自身が評価した state を読みます。
- Auto Scaling グループのインスタンス、ECS のタスクなど、state にない実行時の実体。
- セキュリティグループ、ネットワーク ACL ([network.md](./network.md#範囲に入れないもの) と同じ)。
- 生成し直したときの、手の変更とのマージ。`drift` で追従させます。
