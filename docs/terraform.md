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
| `infracle import terraform STATE_JSON [-o FILE [--check]]` | `terraform show -json` の出力。`-` なら標準入力 | 生成した `.infra` を標準出力か `FILE` へ。`--check` は `FILE` と比べるだけ |
| `infracle drift MODEL STATE_JSON` | モデルのファイルかディレクトリと、state の JSON | 食い違いの診断。なければ終了コード 0、あれば 1 |

使い方の流れ、モデルを置く形、CI での検査は [terraform-flow.md](./terraform-flow.md) が定めます。要点は次のとおりです。

1. `terraform show -json | infracle import terraform - -o model/generated.infra` で生成します。
2. 手で書くものは、`extends "./generated.infra"` で始まる `model/intent.infra` に書きます。数値 (`mtbf`、`estimate` など)、サービス、接続、シナリオ、検査です。生成した宣言を変えるときは、`override` と `delete` で書きます。`generated.infra` は直しません。
3. 構成を変えるたびに、1 のコマンドで `generated.infra` を書き直します。手の変更は `intent.infra` にあるので残ります。`infracle drift model/intent.infra` が、`intent.infra` の `override` が state と合わないところを出します。

この形を決める前は、生成は 1 度きりの骨組みで、そのあとは `drift` の診断を読んで、生成したファイルを手で直していました。手の変更を別のファイルに置けば、生成し直しても失わないので、この手順を改めました ([terraform-flow.md](./terraform-flow.md#問い))。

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
| `aws_eip`、`aws_lb_listener` | 何も作らない。NAT のアドレスとリスナーは、単独では故障しない。リスナー (と `aws_lb_listener_rule`) の `forward` の動作は、S2a でロードバランサーの `forwardsTo` になる ([compromise.md](./compromise.md#生成)) | `default_action`、`action` |
| `aws_instance` | `Component`、`in` はゾーン、`attaches` はサブネット。S2a で `guardedBy` | `availability_zone`、`subnet_id`、`vpc_security_group_ids` |
| `aws_lb` | `Component`、`in` はリージョン、`attaches` はサブネット。S2a で `guardedBy`、`forwardsTo`、`keepsSource` | `subnets`、`security_groups`、`load_balancer_type` |
| `aws_security_group`、`aws_security_group_rule`、`aws_vpc_security_group_ingress_rule` | S2a: `Firewall` と、その `allows` か `allowsAll`。規則の CIDR が何にも当たらなければ、外部の発信元のコンポーネント ([compromise.md](./compromise.md#生成)) | `ingress`、`security_group_id`、`cidr_blocks` など |
| `aws_lb_target_group` と `aws_lb_target_group_attachment` | ロール (`needs: 1`)。対象のインスタンスが `fulfils` する | `target_group_arn`、`target_id` |
| `aws_db_instance` (`multi_az = false`) | `Component`、`in` はゾーン、`attaches` はそのゾーンのサブネット。S2a で `guardedBy` | `availability_zone`、`db_subnet_group_name`、`vpc_security_group_ids` |
| `aws_db_instance` (`multi_az = true`) | フェイルオーバーのロールと、プライマリとスタンバイの 2 つのメンバー。S2a で、メンバーに `guardedBy` | 同上 |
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
| `aws_security_group` | `Firewall` (S2a) |
| リージョン、ゾーン、`Internet` | `Region`、`Zone`、`Network` |

組み込みの型は、`type` や `mode` を型から入れるので、生成する宣言はそれを書きません。型を使う宣言だけを、先頭の `import { ... } from "aws"` に並べます。

### 決めた点

- **経路のキー:** 1 段目で写すのは、宛先 `0.0.0.0/0` の経路 (キー `default`) と、ターゲットがインターネットゲートウェイか NAT ゲートウェイのものだけです。ほかの経路は写さず、`// note:` に残します。ほかの宛先の CIDR とネットワークの対応は、ハイブリッド接続と一緒に T2 で決めます。VPC 内のローカル経路は、`partOf` が表します。
- **関連付けのないサブネット:** VPC のメインの経路表は、Terraform が管理しなければ state にありません。そのサブネットには `routes` を書かず、`// note:` に残します。
- **スタンバイのゾーン:** state には、Multi-AZ の RDS のスタンバイのゾーンがありません。サブネットグループのゾーンが 2 つなら、プライマリでない方をスタンバイのゾーンにします。3 つ以上なら、スタンバイの `in` を書かず、`// note:` に残します。
- **RDS のメンバーの `attaches`:** 自分のゾーンのサブネットだけにします。両方のサブネットにつなぐと、スタンバイへの接続が始点のサブネットの中で完結し、ゾーン 1c の故障が見えなくなります。試作で実際にこの誤りが出たので、規則にしました。
- **ターゲットグループ:** ロードバランサーが振り分けるインスタンスの集まりを、ロールにします。Auto Scaling が作るインスタンスは state にないので、そのグループのメンバーは空になり、`RoleUnderfilled` の診断で気づけます。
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
- 比べる項目は、`in`、`partOf`、`attaches`、`routes`、ロールのメンバーのゾーンの集合と `attaches` の和集合、型 (Multi-AZ かどうか) です。メンバーの `attaches` は、T3 のマージのあとに足しました。それまでは、RDS のサブネットグループをパブリックサブネットに替えても、Cloud SQL のプライベート接続を外しても、`drift` は食い違いなしと言いました。プライマリとスタンバイが `terraform` を持たず、比べる宣言がなかったためです。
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
- T1 の生成では、VPN ゲートウェイへの経路 `192.168.0.0/16` は写さずに `// note:` に残り、`aws_vpn_connection`、`aws_vpn_gateway`、`aws_customer_gateway`、`aws_dx_connection` は `// not modeled:` に並びました。T2 では、これらを写します ([T1 への波及](#t1-への波及))。上の `paths` は、VPN を通る接続を足していないので変わりません。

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

- 対応表の「`Network`」「`Component`」は、上の表の組み込みの型で書きます。`label` は、アドレスをそのまま (エスケープして) 書きます。人が読む名前にするときは、`intent.infra` の `override` で書きます ([terraform-flow.md](./terraform-flow.md#置き方))。`drift` は `label` を読みません。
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
- `DriftKind` の「型」は、宣言が写すものの種類 (ネットワーク、回線、コンポーネント、ロール) です。型の名前ではありません。ただし T2 の Transit Gateway は、`TransitGatewayMultiAz` を継ぐかどうかも見ます ([T2 で解釈した点](#t2-で解釈した点))。`Ec2Instance` を `Component` に書き換えても、型を継ぐ別の型を使っても、食い違いにはしません。`DriftKind` が出た宣言は、項目を比べません。
- ロールのメンバーのゾーンは、state がメンバーを持つロール (Multi-AZ の RDS) についてだけ比べます。モデルのメンバーのうち `terraform` を持たないものだけを数えます。`terraform` を持つメンバー (ターゲットグループのインスタンス) は、自分の宣言で比べます。`fulfils` は比べません。
- `DriftUnmodeled` は、宣言を作る型のリソースだけが対象です。畳み込む型や、何も作らない型 (`aws_route_table`、`aws_eip` など) は、モデルに宣言がなくて当然だからです。このリソースには、モデルの中の位置がないので、診断の位置は state のファイルです。
- 終了コードは、診断が `DriftUnmodeled` の警告だけでも 1 です。「食い違いがあれば 1」と読み、警告かどうかでは分けません。`check` の警告は、終了コードに数えません。
- `drift` の出力は、`bounds:` の行、`check` の診断、食い違いの診断の順です。食い違いがなければ、空行と `ok` で終わります。

**サンプルとテスト**

- [samples/terraform](../samples/terraform/) は、生成したファイル (`generated.infra`) と手で書いたファイル (`intent.infra`) の 2 つで 1 つのモデルです。2 つを 1 ファイルずつ読むと、`intent.infra` は宣言のない参照でエラーになります。ディレクトリに `MODEL` というファイルを置くと、CLI とサンプルを走査するテストは、その `.infra` をまとめて 1 つのモデルとして読みます。
- 試作の出力との比較は、型の名前、`label`、`terraform` を除いた宣言の集合で行います。試作は根の型を書き、アドレスを `label` に使い、`terraform` を書かないためです。比べるのは、種類、`type`、`in`、`partOf`、`attaches`、`routes`、`fulfils`、`needs`、`switchover`、`replication` と、`// note:`、`// not modeled:` の行です。

## T2 ハイブリッド接続と VPC 間

<!-- constrained-by #対応表-t1aws -->
<!-- constrained-by ./network.md#経路の選び方 -->

T2 は、VPN、Direct Connect、VPC ピアリング、Transit Gateway を生成の対象に加えます。判定の基準は T1 と同じで、**state の ID で証明できる回線と経路のホップだけを書きます。** 証明できないものは書かずに `// note:` に残します。

回線を「たぶん使える」として経路のホップに並べると、存在しない冗長性を主張することになり、最小カットセットから回線が消えます。RDS の `switchover: 120s` を上限として読ませたのと同じ種類の誤りなので、避けます。

### 対応表

| Terraform のリソース | 生成する宣言 | 読む属性 |
|---|---|---|
| `aws_vpn_gateway` (VPN ゲートウェイ) | `Network`。「ゲートウェイの向こう側」を表す。`in` は書かない。カスタマーゲートウェイを共有するゲートウェイの組に 1 つ ([回線の遠端](#回線の遠端)) | `vpc_id`、または `aws_vpn_gateway_attachment` |
| `aws_customer_gateway` | `Network`、`partOf` は向こう側のネットワーク | VPN 接続の `customer_gateway_id` |
| `aws_vpn_connection` (`vpn_gateway_id` あり) | `SiteToSiteVpn`、`in` はリージョン、`between` は VPC とカスタマーゲートウェイ | `vpn_gateway_id`、`customer_gateway_id`、`static_routes_only`、`routes` |
| `aws_vpn_connection_route` | 接続の静的経路に畳み込む | `destination_cidr_block` |
| `aws_dx_connection` | `DirectConnect`、`in` はロケーションのドメイン、`between` は VPC と向こう側のネットワーク | `location`、VIF の `connection_id` |
| `aws_dx_private_virtual_interface`、`aws_dx_gateway`、`aws_dx_gateway_association` | 専用線から VPN ゲートウェイまでの結び付きに畳み込む | `connection_id`、`vpn_gateway_id`、`dx_gateway_id`、`associated_gateway_id` |
| (専用線の `location`) | `Domain`、`label` はロケーションの名前 | `location` |
| (VPN ゲートウェイへの経路の宛先 CIDR) | `Network`、`partOf` は向こう側のネットワーク、`cidr` はその CIDR | `destination_cidr_block` |
| `aws_vpc_peering_connection` | `Link`、`type: "peering"`、`in` は要求側のリージョン、`between` は 2 つの VPC | `vpc_id`、`peer_vpc_id` |
| (state にない相手の VPC) | `Network`、`label` は相手の VPC の ID | `peer_vpc_id` |
| `aws_vpc_peering_connection_accepter` | 何も作らない。ピアリングの宣言が表す | |
| `aws_ec2_transit_gateway` | `TransitGatewayMultiAz` か `TransitGateway`、`in` はリージョン、`attaches` はアタッチメントのサブネット | `default_route_table_association`、`default_route_table_propagation` |
| `aws_ec2_transit_gateway_vpc_attachment` | Transit Gateway の `attaches` に畳み込む | `subnet_ids`、`vpc_id`、既定の経路表の 2 つの属性 |
| `aws_vpn_gateway_route_propagation`、経路表の `propagating_vgws` | 何も作らない。`// note:` に残す | |

### 言語への追加

| 追加 | 付く型 | 値 | 意味 |
|---|---|---|---|
| 項目 `cidr` | `Network` | 文字列 | このネットワークが表す宛先の CIDR。`drift` だけが読む。アドレスのない宛先のネットワークを、経路のキーとして state と照らすため |

ゾーンを `label` で照らす T1 の方法は、CIDR には使いません。CIDR のネットワークは、利用者が `label` を「社内 LAN」のように書き換えたくなるものだからです。

### 回線の遠端

VPN の遠端は、カスタマーゲートウェイのネットワークです。宛先 CIDR のネットワークとカスタマーゲートウェイのネットワークは、どちらも「向こう側」のネットワークを `partOf` にします。VPN で遠端に着いたあと、共通の祖先 (向こう側のネットワーク) を通るローカル経路で宛先に届きます。

**向こう側のネットワークは、カスタマーゲートウェイを共有する VPN ゲートウェイの組に 1 つです。** VPC ごとに VPN ゲートウェイがあり、どれも同じカスタマーゲートウェイにつなぐ構成はよくあります。カスタマーゲートウェイは 1 台の機器なので、その向こうにあるものは、それを使うどのゲートウェイからも向こうにあります。これは state の ID で証明できます。組は、ゲートウェイを頂点、共有するカスタマーゲートウェイを辺とした連結成分です。組のネットワークは、state で最初に出るゲートウェイの名前とアドレスで書きます。ほかのゲートウェイには宣言を作らず、`// note:` に残します。カスタマーゲートウェイを共有しないゲートウェイは、別の組です。同じ拠点かもしれませんが、state からは分からないので、別の向こう側として書きます。

```text
SubnetAppA -> VpnConnectionTokyo -> CustomerGatewayTokyo -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16
```

- **同じカスタマーゲートウェイは、同じ遠端です。** state が証明できるのはここまでです。別のカスタマーゲートウェイの 2 本を同じ拠点とはみなしません。
- **カスタマーゲートウェイには数値を書きません。** 社内のルーターなので、数値は利用者が知っています。`mtbf` などを書き足すと基本事象になり、同じカスタマーゲートウェイに着く 2 本の VPN の共有の故障点として、カットセットに現れます (試作で `{CustomerGatewayTokyo, VpnConnectionOsaka}` を確かめました)。
- **向こう側のネットワークにも数値を書きません。** これは VPN ゲートウェイ自身ではなく、ゲートウェイの向こうにある社内のネットワーク全体です。AWS の VPN の SLA は、VPN ゲートウェイを含む接続を測るので、VPN ゲートウェイ自身の故障は回線の数値に含めて数えます。同じゲートウェイを使う VPN と専用線が、ゲートウェイの故障を共有することは表しません。
- **専用線の遠端は、VPN ゲートウェイのネットワークそのものです。** 専用線の向こうのルーターは state にありません。専用線の `in` はロケーションのドメインなので、同じロケーションの 2 本は `{DxLocationEqTY2}` を共有します ([N1 の {TY2}](./network.md#例で確かめる値) と同じ)。

### 経路の規則

VPN ゲートウェイ、ピアリング、Transit Gateway をターゲットにする経路を、次の規則でキーとホップにします。

**宛先のネットワーク (キー)**

キーは、ターゲットが届けられる側のネットワークの中からだけ選びます。無関係な VPC の CIDR に一致しても、その VPC はキーにしません。

| ターゲット | キー |
|---|---|
| VPN ゲートウェイ | 宛先 CIDR のネットワーク。向こう側のネットワークと CIDR の組に 1 つ作る。名前は `Cidr192_168_0_0_16` の形で、重なれば末尾に番号 (2 から) を付ける。ホップが 1 本も証明できない経路でも作る。BGP の回線を、利用者がそのキーに足せるようにするため |
| ピアリング (相手の VPC が state にある) | 相手の VPC とそのサブネットのうち、`cidr_block` が宛先とちょうど等しいもの。ちょうど 1 つでなければ、`// note:` に残して写さない。VPC の一部だけを指す宛先も、写さない |
| ピアリング (相手の VPC が state にない) | 相手の VPC のネットワーク。ピアリングは相手の VPC の中にしか届けないので、どの宛先も相手の VPC にある |
| Transit Gateway | 同じ Transit Gateway に付いた、ほかの VPC とそのサブネットのうち、`cidr_block` が宛先とちょうど等しいもの。ちょうど 1 つでなければ、`// note:` に残して写さない |

**同じキーが 2 回出たとき:** 相手の VPC が state にないピアリングに 2 つの宛先があると、どちらも相手の VPC のキーになります。ホップが同じなら 1 つにまとめます。ホップが違えば、どちらが正しいか決められないので、どちらも写さずに `// note:` に残します。

**ホップ**

| ターゲット | ホップ | 証明 |
|---|---|---|
| VPN ゲートウェイ | 静的経路にその CIDR をちょうど持つ VPN 接続のすべて | `routes` |
| VPN ゲートウェイ (静的経路で決まらない) | そのゲートウェイの接続が、BGP の 1 本だけなら、その 1 本 | ほかに出口がない。広告していることは仮定なので、`// note:` に書く |
| ピアリング | そのピアリング | ID |
| Transit Gateway | Transit Gateway。ただし下の条件をすべて満たすときだけ | 既定の経路表 |

- **BGP の接続は、経路のホップに書きません** (上の 1 本だけの場合を除きます)。どの宛先を広告しているかは state にないからです。回線の宣言は書くので、利用者が経路表に足せます。`// note:` でそう促します。
- **伝播した経路は写しません。** `propagating_vgws` や `aws_vpn_gateway_route_propagation` の経路は、宛先が state にありません。サブネットごとに `// note:` に残します。
- **Transit Gateway の条件:** (1) Transit Gateway の既定の関連付けと伝播が `enable`。(2) どのアタッチメントも、既定の経路表への関連付けと伝播が `true`。値がないものは、証明できないものとして扱います。(3) state に Transit Gateway の経路表、経路、関連付け、伝播のリソースがない。このとき既定の経路表は、すべてのアタッチメントを互いに届かせます。どれかが欠ければ、どのアタッチメントからどこへ届くかが証明できないので、経路を写さずに `// note:` に残します。
- **Transit Gateway の始点のゾーン:** サブネットのゾーンに、同じ VPC のアタッチメントのサブネットがなければ、そのサブネットから Transit Gateway には届きません。経路を写さずに `// note:` に残します。

### 型の選び方

- **Transit Gateway:** どの VPC のアタッチメントも 2 つ以上のゾーンにサブネットを持てば `TransitGatewayMultiAz` (SLA 99.99%)、そうでなければ `TransitGateway` (99.9%) です。
- **ピアリング:** 組み込みの型がないので `Link` と `type: "peering"` です。AWS はピアリングに SLA を出していません。`Link` は数値の有無によらず基本事象なので、ピアリングを通る接続は、利用者が `estimate` などを書くまで、どちらの basis でも `not decided` です。これは意図どおりで、根拠のない数値を作らないためです。
- **冗長構成の SLA:** Direct Connect を 2 本以上使う構成の SLA (99.9% や 99.99%) を表す構文は加えません。生成は専用線ごとに `DirectConnect` (1 本の SLA の 95%) を書き、冗長性はカットセットと厳密な計算が構造から求めます。契約上の値を構成全体に当てると、2 本が同じロケーションにあるときの共有の故障を隠すからです。

### 写さないもの

次のものは宣言を作らず、`// note:` に残します。`drift` の `DriftUnmodeled` の対象にもしません。

- Transit Gateway で終わる VPN 接続 (`transit_gateway_id`) と、transit VIF。回線の近端がネットワークにならないためです。
- VIF が VPN ゲートウェイに届かない専用線。VIF が 2 つ以上のゲートウェイに届く専用線。
- VPC に付いていない VPN ゲートウェイの VPN 接続。
- 接続のない VPN ゲートウェイ。
- カスタマーゲートウェイを共有する組の、2 つ目以降の VPN ゲートウェイ。組の向こう側のネットワークが表します。

### T2 の食い違いの検査

T1 の規則に、次を加えます。

| 宣言 | 比べる項目 |
|---|---|
| 向こう側のネットワーク | あるかないかだけ。組の最初のゲートウェイのアドレスで照らす |
| カスタマーゲートウェイのネットワーク | `partOf` |
| 宛先 CIDR のネットワーク | `cidr` と `partOf` の組で、state の経路の宛先と照らす。同じ CIDR が 2 つの向こう側にあるとき、`cidr` だけでは決まらないため |
| VPN、専用線、ピアリングの回線 | `in`、`between` |
| Transit Gateway | `in`、`attaches`、型が `TransitGatewayMultiAz` を継ぐかどうか |

- **比べる経路のキー:** state にあるキーと、モデルにあるキーの両方です。キーは、アドレスか、`cidr` と `partOf` の組で照らします。証明できるホップが 0 本になったキーも比べます。モデルにしかないキーは、state のホップが 0 本のキーとして比べます。state から経路が消えたのに、食い違いなしと言わないためです。
  - アドレスを持たないホップ (手で書いた回線など) は、比べる値に入りません。そのため、`OnPrem: [Dx1, Dx2]` のような手書きのホップだけのキーは、これまでどおり食い違いになりません。
  - **伝播の例外:** 経路表が VPN ゲートウェイから伝播を受けるとき、そのゲートウェイの向こう側にある宛先のキーには、そのゲートウェイの接続を足しても食い違いになりません。伝播した経路の宛先は state にないので、利用者が手で書くものだからです。ほかの回線を足せば食い違いです。
- **経路のホップ:** 生成の規則が証明するホップは、モデルにすべてなければなりません。モデルは、同じ VPN ゲートウェイの BGP の接続と専用線を足しても構いません。生成の note が足すよう促したものだからです。それ以外の回線を足すと `DriftMismatch` です。
- **ロケーションのドメイン:** ゾーンと同じく `label` で照らします。
- **アドレスのないネットワーク** (state にない相手の VPC) への参照は、T1 と同じく比べません。
- `DriftUnmodeled` は、生成が宣言を作るリソースだけが対象です。「写さないもの」に挙げたリソースは対象にしません。

### T2 の例

<!-- constrained-by #経路の規則 -->

[hybrid.tf](../prototype/terraform/hybrid.tf) は、次の構成です。

- VPN ゲートウェイ `vgw` に、静的経路の VPN 2 本 (東京、大阪)、BGP の VPN 1 本、専用線 1 本。
- 2 つ目の VPC と VPN ゲートウェイ `vgw2`。VPN は東京と同じカスタマーゲートウェイにつなぐ。
- ピアリング 2 つ。相手の VPC が state にあるもの (`data`) と、ないもの (`partner`、宛先 2 つ)。`data` の VPC の一部だけを指す経路 `10.1.5.0/24`。
- Transit Gateway 1 つ。state は [make_hybrid_state.py](../prototype/terraform/make_hybrid_state.py) が、本物の `plan` の設定の式の `references` から参照を埋めて作りました。[試作](../prototype/terraform/hybrid.py) の生成に、端点と接続を手で足すと、`check` はエラーなく通り、`paths` と `cuts` は次のとおりです。

```text
ToLedger  app → 台帳                     {ApNortheast1} {ApNortheast1a} {VpnConnectionOsaka, VpnConnectionTokyo}
  SubnetAppA -> VpnConnectionOsaka -> CustomerGatewayOsaka -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16
  SubnetAppA -> VpnConnectionTokyo -> CustomerGatewayTokyo -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16
ToBranch  app → 支店 (172.16.0.0/12)     {ApNortheast1} {ApNortheast1a} {VpnConnectionOsaka}
ToData    app → data (ピアリング)        {ApNortheast1} {ApNortheast1a} {VpcPeeringConnectionData}
  SubnetAppA -> VpcPeeringConnectionData -> VpcData -> local(VpcData) -> SubnetData
ToShared  app → shared (Transit Gateway) {ApNortheast1} {ApNortheast1a} {Ec2TransitGatewayHub}
  SubnetAppA -> Ec2TransitGatewayHub -> SubnetShared
  SubnetAppA -> Ec2TransitGatewayHub -> SubnetAppC -> Ec2TransitGatewayHub -> SubnetShared
```

- `172.16.0.0/12` を静的経路に持つのは大阪の 1 本だけなので、`ToBranch` のホップは 1 本で、単独でカットセットになります。BGP の `backup` と専用線 `ty2` はどの経路のホップにもならず、回線の宣言と `// note:` だけが出ます。
- `ToShared` の 2 本目の道は、Transit Gateway をもう一度通ります。コンポーネントは道の中で重複してよいからです。この道は 1 本目の事象をすべて含むので、稼働率とカットセットを変えません。
- Transit Gateway の型は `TransitGateway` です。shared の VPC のアタッチメントが 1 つのゾーンだけだからです。
- `vgw2` は東京のカスタマーゲートウェイを `vgw` と共有するので、宣言を作らず、向こう側は `VpnGatewayVgw` です。2 つ目の VPC からの接続は `SubnetApp2 -> VpnConnectionApp2 -> CustomerGatewayTokyo -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16` で、宛先は `app` からの接続と同じ `Cidr192_168_0_0_16` です。
- `partner` の 2 つの宛先は、どちらもホップが `VpcPeeringConnectionPartner` なので、キー `PeerVpcVpc0partner` 1 つにまとまります。`10.1.5.0/24` は写さず、`// note:` に残ります。
- Transit Gateway の否定側を、state を書き換えて確かめました。アタッチメントの伝播を `false` にする、関連付けの属性を消す、Transit Gateway の経路表のリソースを足す、のどれでも、Transit Gateway をホップにする経路はなくなり、`// note:` が 1 つ出ます。
- [samples/terraform-hybrid](../samples/terraform-hybrid/) は、このほかに、取引先への `ToPartner`、`shared` から `app` への `SharedToApp`、`data` から `app` への `DataToApp`、2 つ目の VPC の `app2` から台帳への `App2ToLedger` を持ちます。
- `// note:` には、Transit Gateway で終わる VPN `tgw`、VIF のない専用線 `os1`、BGP の `backup` と `ty2`、VPN ゲートウェイから伝播する `app["c"]` の経路表が並びます。

実装は、この生成結果と `paths`、`cuts` を再現するテストを持ちます。`drift` は、hybrid の state を次のように書き換えて、ちょうど次の診断が出ることを確かめます。

| state の書き換え | 診断 |
|---|---|
| `aws_vpn_connection.osaka` の静的経路から `172.16.0.0/12` を消す | `DriftMismatch` (`routes`) が `SubnetAppA` と `SubnetAppC` に 1 つずつ。`Cidr172_16_0_0_12` を運ぶ接続が証明できなくなり、モデルに残る `VpnConnectionOsaka` は静的経路の接続なので、足してよいホップでもない |
| `aws_dx_connection.ty2` の `location` を `EqOS1` にする | `DriftMismatch` (`in`) が 1 つ |
| `aws_ec2_transit_gateway_vpc_attachment.app` の `subnet_ids` から `app["c"]` を外す | `DriftMismatch` が 2 つ。Transit Gateway の `attaches` と、`SubnetAppC` の `routes` (ゾーン 1c にアタッチメントがなくなり、`VpcShared` へ届かない) |
| `aws_vpn_connection.backup` を消す | `DriftMissing` が 1 つ |

モデルの `app["a"]` の経路の `Cidr192_168_0_0_16` に `VpnConnectionBackup` を足しても、食い違いになりません。`VpcPeeringConnectionData` を足すと `DriftMismatch` です。

### T1 への波及

- [shop.tf](../prototype/terraform/shop.tf) の state の生成結果が変わります。VPN ゲートウェイの接続が BGP の 1 本だけなので、`192.168.0.0/16` の経路が `VpnConnectionOnprem` をホップに写り、VPN ゲートウェイ、カスタマーゲートウェイ、宛先 CIDR のネットワークと VPN の回線が加わります。VIF のない専用線 `ty2` は `// note:` に移ります。`samples/terraform` と、生成結果を固定するテストは、意図して更新します。
- T1 の生成結果で書いたモデルに `drift` をかけると、VPN 類が `DriftUnmodeled` になり、終了コード 1 になります。生成し直すか、宣言を足してください。
- それ以外のモデルの出力は、1 バイトも変えません。

### T2 で解釈した点

<!-- constrained-by #t2-ハイブリッド接続と-vpc-間 -->
<!-- constrained-by #t1-で解釈した点 -->

この文書が定めていなかったり、試作と食い違ったりした点を、T2 の実装で次のように読みました。迷ったところは、証明できるホップが少ない読みにしました。T1 の解釈は、ここに書かない限り、そのままです。上の「T2 の食い違いの検査」の表の 4 つの書き換えと、手で足す 2 つの例は、実装で動かして、診断の数も書いたとおりになりました。

**生成の入力**

- 静的経路は、VPN 接続の属性 `routes` だけから読みます。`static_routes_only` が真でない接続と、その属性のない接続は、BGP として扱います。`aws_vpn_connection_route` は、表のとおり畳み込みますが、読みません。接続の `routes` に載らない `aws_vpn_connection_route` は、何も証明しないからです。接続の `routes` から経路を消すと、接続はその宛先を運ぶと証明できなくなります。
- VPN ゲートウェイが付く VPC は、`vpc_id` と `aws_vpn_gateway_attachment` の `vpc_id` の和で決めます。ちょうど 1 つで、state に `aws_vpc` があるときだけ、付いているとします。2 つ以上や、state にない VPC は、付いていないものとして扱います。
- VPC に付いていない VPN ゲートウェイ自身は、`// not modeled:` ではなく `// note:` に残します。表にある型のリソースだからです。その VPN 接続の note は、表のとおりです。
- カスタマーゲートウェイが state にない VPN 接続は、遠端が決まらないので、写さずに `// note:` に残します。どの VPN 接続の遠端にもならないカスタマーゲートウェイも、宣言を作らず、`// note:` に残します (試作は `// not modeled:` に並べます)。
- 「そのゲートウェイの接続が BGP の 1 本だけ」の規則は、BGP の VPN 接続だけを数えます。専用線が 1 本だけのゲートウェイは、ホップを写しません。試作は専用線も BGP として数えますが、この文書は「BGP の接続」と「専用線」を別のものとして書いています。「1 本だけ」の数え方は、VPN と専用線を合わせたゲートウェイの接続の数です。
- ゲートウェイへの経路のうち、サブネットの VPC に付いていないゲートウェイへのものは、写さずに `// note:` に残します。
- 宛先が IPv4 の CIDR でない経路 (IPv6、プレフィックスリスト) は、ゲートウェイ、ピアリング、Transit Gateway のどれがターゲットでも、写さずに `// note:` に残します。
- ピアリングは、要求側が state に `aws_vpc` で、`peer_vpc_id` がある場合だけ写します。相手が state にない、または VPC でない ID は、「state にない相手の VPC」として書きます。
- Direct Connect は、VIF が届く VPN ゲートウェイのうち、VPC に付いているものだけを数えます。
- Transit Gateway のアタッチメントに `vpc_id` がない、またはサブネットが state にない場合、そのサブネットは `attaches` に入りません。型の判定は、state にあるサブネットのゾーンだけで行います。

**生成の出力**

- 経路は、キーを先に決めてから、ホップを証明します。キーが決まり、ホップが 1 本も証明できない経路 (証明できない Transit Gateway、アタッチメントのないゾーン、静的経路にない宛先) は、ホップのない項目として持ちます。ファイルには書かず、`drift` は比べます。
- 証明できない Transit Gateway と、アタッチメントのないゾーンの `// note:` は、サブネットごとです。Transit Gateway 自身の `// note:` は、1 つです。
- `// note:` の順は、試作と同じです。接続、専用線、ゲートウェイ、BGP、ピアリング、Transit Gateway の順で、そのあとにサブネットごとの順です。名前を含む 2 つの `// note:` は、全部の宣言を書いたあとで名前を入れます。
- 宣言の順は、リージョン、ゾーン、ロケーション、`Internet`、そして対応表の型の順です。対応表の型の順は、VPC、サブネット、VPN ゲートウェイ (向こう側のネットワークと宛先の CIDR)、カスタマーゲートウェイ、インターネットゲートウェイ、NAT ゲートウェイ、VPN 接続、専用線、ピアリング (相手の VPC を先に)、Transit Gateway、ターゲットグループ、インスタンス、ロードバランサー、データベースです。同じ型の中は state の順です。試作の順とは違い、試作との比較は宣言の名前で行います。
- 宛先の CIDR のネットワークは、`label` が CIDR で、`partOf` と `cidr` を持ちます。`terraform` は書きません。

**食い違いの検査**

- ホップの規則は、証明したホップがすべてモデルにあり、モデルのほかのホップは、生成が足してよいとするものだけです。足してよいのは、同じ VPN ゲートウェイの BGP の接続と専用線です。キー `default` は、足してよいものがなく、T1 と同じです。
- 比べる経路のキーは、state のキー、`default`、モデルのキーです。実装の当初は、モデルにしかないキーを比べず、state から VPN ゲートウェイ、ピアリング、Transit Gateway への経路を消しても食い違いなしと言いました。マージのあとの確認で見つけて直し、3 通りの経路を消すテストと、伝播の例外のテストを足しました。
- `terraform` を持たない宛先のネットワークの宣言は、それだけでは比べません。アドレスがないからです。経路のキーとして `cidr` と `partOf` が合うときだけ、state の宛先と結び付きます。
- Direct Connect の `in` は、ロケーションの `Domain` (`level` のないドメイン) のラベルで比べます。ほかの種類の宣言の `in` は、これまでどおり、リージョンとゾーンだけです。
- Transit Gateway が `TransitGatewayMultiAz` を継ぐかどうかの食い違いは、`DriftKind` です。表は診断を決めていません。種類 (コンポーネント) は合っていて、型の選び方が違うので、`DriftKind` としました。モデルは、宣言の型が継ぐ型の名前を持つので、別の型が `TransitGatewayMultiAz` を継いでも、同じとみなします。
- `DriftUnmodeled` は、生成が宣言を作ったリソースだけが対象です。T1 では「宣言を作る型のリソース」と同じでした。T2 では、同じ型でも宣言を作らないリソース (Transit Gateway で終わる VPN、VIF のない専用線、2 つ目以降の VPN ゲートウェイ) があるので、型ではなく、生成した宣言で決めます。
- モデルが `terraform` に書いたリソースを、state が宣言として作らなくなったとき (VPN ゲートウェイが、向こう側のネットワークの代表でなくなったなど) は、診断を出しません。T1 の、対応表にない型のリソースと同じ読みです。
- 経路の食い違いのメッセージは、キーごとに `キー: ホップ` を並べます。ホップがなければ `none` です。宛先の CIDR のキーは `CIDR behind アドレス` と書きます。

**サンプルとテスト**

- [samples/terraform-hybrid](../samples/terraform-hybrid/) は、生成したファイルと、端点、接続、シナリオ、検査を書いた `intent.infra` の 2 つで 1 つのモデルです。社内、支店、取引先の端点は `scope: "external"` の外部のコンポーネントで、ゾーンは持ちません。VPC の中の 3 つの端点は、サブネットのゾーンに置きます。`UnplacedComponent` の警告は出ません。
- `paths` の出力は、フローごとに長い道を先に出すので、「T2 の例」の道の並びとは違うものがあります (`ToShared`)。テストは、道を並べ替えてから比べます。「T2 の例」の表は、道を書かないフロー (`ToBranch`) を持つので、そのフローの道は比べません。
- 試作の出力との比較は、T1 と同じ項目に `between` を加え、`cidr` を除きます。`// note:` は、順も含めて、試作と同じです。`scripts/gen-oracle.sh` は、`tf_import.py` が `hybrid.py` を同じディレクトリから読むので、`-I` を付けずに動かします。

## T3 GCP

<!-- constrained-by #対応表-t1aws -->
<!-- constrained-by ./network.md#経路の選び方 -->

T3 は、Google Cloud のリソース (`google_*`) を生成の対象に加えます。範囲は T1 と同じで、ネットワーク、サブネット、NAT、インスタンス、ロードバランサー、データベースです。判定の基準も T1、T2 と同じで、**state の ID で証明できるものだけを書きます。**

GCP のネットワークは、次の 3 点で AWS と違います。T3 の規則の大半は、この違いから来ます。

- **VPC ネットワークはグローバルです。** リージョンにもゾーンにも置かれません。サブネットはリージョンに置かれ、ゾーンには置かれません。
- **経路は VPC ネットワークに付きます。** サブネットごとの経路表はありません。インターネットへの既定の経路は GCP が自動で作るので、state にリソースとして現れません。インターネットゲートウェイのリソースもありません。
- **外への出口はインスタンスごとに決まります。** 外部 IP (`access_config`) のあるインスタンスは直接出ます。外部 IP のないインスタンスは、サブネットを受け持つ Cloud NAT を通ります。

### T3 の対応表

| Terraform のリソース | 生成する宣言 | 読む属性 |
|---|---|---|
| (リソースの `region`) | `Region` | `region` |
| (インスタンスと Cloud SQL のゾーン) | `Zone`、`in` はゾーン名から末尾の `-<文字>` を除いたリージョン | `zone`、`location_preference` |
| `google_compute_network` | `VpcNetwork`。`in` は書かない | `delete_default_routes_on_create` |
| `google_compute_subnetwork` | `Subnetwork`、`in` はリージョン、`partOf` はネットワーク、`routes` は [T3 の経路の規則](#t3-の経路の規則) | `region`、`network` |
| `google_compute_route` | サブネットの `routes` に畳み込む | `network`、`dest_range`、`priority`、`tags`、`next_hop_gateway` |
| `google_compute_router_nat` | `CloudNat`、`in` はルーターのリージョン、`attaches` はルーターのネットワークと `Internet` | `router`、`region`、`source_subnetwork_ip_ranges_to_nat`、`subnetwork` |
| `google_compute_router` | NAT に畳み込む | `network`、`region` |
| `google_compute_instance` | `GceInstance` か `GceMemoryOptimizedInstance`、`in` はゾーン、`attaches` はネットワークインターフェースのサブネット (外部 IP があれば `Internet` も)、`fulfils` はバックエンドサービス。S2b で `guardedBy` ([compromise.md](./compromise.md#s2b-の生成)) | `zone`、`machine_type`、`network_interface`、`tags`、`service_account` |
| `google_compute_backend_service`、`google_compute_region_backend_service` | ロール (`needs: 1`)。非マネージドのインスタンスグループのインスタンスが `fulfils` する | `backend[].group` |
| `google_compute_instance_group` | バックエンドサービスのメンバーに畳み込む | `instances` |
| `google_compute_instance_group_manager`、`google_compute_region_instance_group_manager` | 何も作らない。インスタンスが state にないので、ロールのメンバーは空。`// note:` に残す | `instance_group` |
| `google_compute_global_forwarding_rule` | `CloudLoadBalancing`、`scope: "global"`、`attaches` は下の規則。S2b で `forwardsTo` | `load_balancing_scheme`、`target` |
| `google_compute_forwarding_rule` | `CloudLoadBalancing` か `CloudLoadBalancingStandardTier`、`in` はリージョン、`attaches` は下の規則。S2b で `forwardsTo`、`backend_service` を持つ (パススルーの) ものは `passthrough: true` も | `load_balancing_scheme`、`network_tier`、`subnetwork`、`target`、`backend_service`、`network`、`region` |
| `google_compute_target_http_proxy`、`google_compute_target_https_proxy` とリージョンの同種、`google_compute_url_map`、`google_compute_region_url_map` | 転送ルールからバックエンドサービスまでの結び付きに畳み込む。S2b の `forwardsTo` は `path_matcher[].route_rules[].service` も読む | `url_map`、`default_service`、`path_matcher` |
| `google_compute_firewall` | S2b: 有効な受信の許可の規則は `Firewall` と、その `allows` か `allowsAll`。拒否と無効の規則は `// note:`、外向きの規則は何も作らない ([compromise.md](./compromise.md#s2b-の生成)) | `network`、`direction`、`disabled`、`allow`、`deny`、`source_ranges`、`source_tags`、`source_service_accounts`、`target_tags`、`target_service_accounts` |
| `google_sql_database_instance` (可用性が `REGIONAL`) | フェイルオーバーのロールと、プライマリとスタンバイの 2 つのメンバー | `settings[0]` の `effective_availability_type`、`edition`、`location_preference`、`ip_configuration` |
| `google_sql_database_instance` (可用性が `ZONAL`) | `Component`、`type: "rdbms"`、`in` はゾーン | 同上 |
| `google_compute_instance_template`、`google_compute_region_instance_template`、`google_service_networking_connection` | 何も作らない。インスタンスやロールの結び付きを決めない。S2b で、テンプレートのタグとサービスアカウントに当たる規則は `// note:` に残す | `tags`、`service_account` |
| `google_compute_health_check`、`google_compute_region_health_check`、`google_compute_global_address`、`google_compute_address` | 何も作らない。単独では故障しない | |

**ロードバランサーの `attaches`:** 外部の転送ルール (`load_balancing_scheme` が `EXTERNAL` か `EXTERNAL_MANAGED`) は `Internet` に付けます。内部の転送ルールは、自分の `subnetwork` に付けます。どちらも、背後のバックエンドサービスのインスタンスのサブネットにも付けます。背後のバックエンドサービスは、`backend_service` か、`target` のプロキシから URL マップの `default_service`、`path_matcher[].default_service`、`path_rule[].service` をたどって決めます。T1 と同じく、ロードバランサーはバックエンドのロールを `requires` しません。

**Cloud SQL の `attaches`:** `private_network` のネットワークに付けます。`ipv4_enabled` が真なら `Internet` にも付けます。プライベート接続の実体はサービスプロデューサーの VPC とのピアリングですが、state はその VPC を持たないので、利用者のネットワークに直接付けます。メンバーはゾーンに置くので、ゾーンの故障はメンバーの `in` が表します。

**Cloud SQL の HA のメンバー:** プライマリは `location_preference.zone`、スタンバイは `location_preference.secondary_zone` に置きます。値がなければ、そのメンバーの `in` を書かず、`// note:` に残します。今の provider (7.x) には、実際のゾーンを持つ計算される属性がないためです。ロールには `switchover: 60s` と `replication: "sync"` を書きます。どちらも Google の文書が根拠です ([High availability](https://docs.cloud.google.com/sql/docs/postgres/high-availability))。

- 複製: "Through synchronous replication to each zone's persistent disk, all writes made to the primary instance are replicated to disks in both zones before a transaction is reported as committed."
- 切り替え: "When a failover occurs, you can expect the instance to be unavailable for about sixty seconds. This duration might differ based on your Cloud SQL environment." これは目安で、上限ではありません。RDS の `120s` と同じく、`// note:` で置き換えを求めます。

### T3 の型の選び方

| 条件 | 書く型 |
|---|---|
| `machine_type` が `m1-`、`m2-`、`m3-`、`m4-`、`x4-` で始まる (メモリ最適化のマシンファミリー) | `GceMemoryOptimizedInstance` |
| それ以外のインスタンス | `GceInstance` |
| グローバルの転送ルール | `CloudLoadBalancing` (グローバルの転送ルールは Premium Tier だけ) |
| リージョンの転送ルールで `network_tier` が `STANDARD` | `CloudLoadBalancingStandardTier` |
| リージョンの転送ルールで、それ以外 | `CloudLoadBalancing` |
| Cloud SQL の HA で `edition` が `ENTERPRISE_PLUS` | `CloudSqlEnterprisePlusHa`。型が `mode` を決めないので、`mode: "failover"` を書く |
| Cloud SQL の HA で、それ以外 | `CloudSqlEnterpriseHa` |
| Cloud SQL の `ZONAL` | `Component`。Cloud SQL の SLA は単一ゾーンのインスタンスを対象から外すので、型はない ([SOURCES.md](../presets/SOURCES.md)) |
| バックエンドサービス | `Role` (`needs: 1`)。`GceMultiZone` は SLA の主張で、構成の条件を確かめないので使わない。T1 のターゲットグループと同じ |
| `google_compute_firewall` (有効な受信の許可) | `Firewall` (S2b)。当たる規則のないインスタンスには、ネットワークの暗黙の拒否の `Firewall` (`terraform` なし) |

可用性は `effective_availability_type` を読み、なければ `availability_type` を読みます。前者は、API が返す実際の値です。

### 型の名前の衝突

組み込みの型 `aws.Subnet` と `gcp.Subnet` は同じ名前で、1 つのモデルで両方は `import` できませんでした ([presets.md](./presets.md))。T3 では、`gcp.Subnet` を **`gcp.Subnetwork`** に改めます。GCP の API と Terraform のリソースの名前 (`google_compute_subnetwork`) に合わせた名前です。

- **組み込みモジュールどうしで、型の名前は重ならない。** これをテストで確かめます。新しい型を足して重なれば、テストが落ちます。
- **`import` の別名は足しません。** 名前が重ならなければ、AWS と GCP の両方を持つ state から生成したファイルも、手で書いた AWS のモデルと同じディレクトリに置けます。
- 生成するファイルは、使うモジュールごとに `import` を 1 行ずつ書きます。`aws` が先です。

### T3 の経路の規則

<!-- constrained-by ./network.md#経路の選び方 -->

**インターネットへの既定の経路。** VPC ネットワークごとに、タグのない `0.0.0.0/0` の経路の候補を集めます。

- **システムの既定の経路:** `delete_default_routes_on_create` が偽なら、GCP がネットワークを作るときに既定のインターネットゲートウェイへの経路 (優先度 1000) を作ります。state にはありませんが、この属性が根拠です。
- **`google_compute_route`:** そのネットワークの、`dest_range` が `0.0.0.0/0` で、`tags` が空の経路です。

優先度の値が最も小さい候補が、すべて既定のインターネットゲートウェイ (`next_hop_gateway` が `default-internet-gateway` で終わる) に向かうときだけ、ネットワークは「インターネットへの既定の経路を持つ」とします。ほかの次ホップ (インスタンス、内部 LB、IP、VPN トンネル) が混じれば、既定の経路を持たないとして、`// note:` に残します。T3 はそれらの次ホップを写さないので、インターネットに出られるとは言いません。

**サブネットの `routes`。** ネットワークがインターネットへの既定の経路を持ち、サブネットを受け持つ Cloud NAT があれば、`default` にその NAT を書きます。それ以外の場合、`routes` は書きません。Cloud NAT が受け持つサブネットは、次で決めます。

- NAT のルーターと同じネットワークの、同じリージョンのサブネットです。
- `source_subnetwork_ip_ranges_to_nat` が `ALL_SUBNETWORKS_ALL_IP_RANGES` か `ALL_SUBNETWORKS_ALL_PRIMARY_IP_RANGES` なら、そのすべてのサブネットです。
- `LIST_OF_SUBNETWORKS` なら、`subnetwork[]` に挙がり、`source_ip_ranges_to_nat` が `ALL_IP_RANGES` か `PRIMARY_IP_RANGE` を含むサブネットです。セカンダリの範囲だけなら、`// note:` に残します。

NAT がサブネットを受け持つのに、ネットワークがインターネットへの既定の経路を持たなければ、`// note:` に残します。

**外部 IP のあるインスタンス。** インスタンスの `attaches` に `Internet` を加えます。そのインスタンスの外向きの通信は、NAT を通りません。サブネットの `routes` は外部 IP のないインスタンスのためのもので、外部 IP のあるインスタンスは自分の `attaches` から直接 `Internet` に出ます。インターフェースのネットワークがインターネットへの既定の経路を持たなければ、`Internet` に付けず、`// note:` に残します。

サブネットに外部 IP のあるものとないものが混じっていても、この書き方なら区別できます。直接の道と NAT の道を、サブネットの経路の OR にはしません。OR にすると、NAT しか使えないインスタンスについて、NAT を単一障害点から外してしまいます。

外部 IP のあるインスタンスから `Internet` への接続の道は、`Internet` だけで、最小カットセットは空です。リージョンやゾーンの故障は、接続ではなく、インスタンス自身の `in` が表します。接続は端点を含まないからです ([network.md](./network.md#経路が稼働する条件))。インスタンスを `requires` するサービスでは、両方が数えられます。

**`Internet` の `routes`。** 書きません。GCP には、インターネットからサブネットに入る経路の表がありません。インターネットから届くのは、`Internet` に付いたもの (外部 IP のあるインスタンス、外部のロードバランサー、公開 IP の Cloud SQL) だけです。

**写さない経路。** `0.0.0.0/0` 以外の宛先の経路と、タグのある経路は、`// note:` に残します。タグのある経路は、タグを持つインスタンスにだけ効くので、サブネットの経路として書けません。

### 参照の解決

GCP の provider は、参照を 3 つの形で state に書きます。

| 形 | 例 | 使う属性の例 |
|---|---|---|
| 完全な URL | `https://www.googleapis.com/compute/v1/projects/P/global/networks/shop` | サブネットの `network`、インスタンスのサブネット、インスタンスグループの `instances`、バックエンドの `group` |
| 相対の ID | `projects/P/global/networks/shop` | Cloud SQL の `private_network` |
| 名前だけ | `nat-router` | NAT の `router` |

- URL は、`https://www.googleapis.com/compute/<バージョン>/` を除いた残りで比べます。リソースは、`id` と、同じように前を除いた `self_link` の両方で引けます。完全な URL と相対の ID は、同じリソースを指します。
- NAT の `router` は名前だけなので、NAT の `project` と `region` を合わせて、`projects/<project>/regions/<region>/routers/<router>` として引きます。
- 解決できない参照は、黙って捨てずに `// note:` に残します。黙って捨てると、`drift` が「食い違いなし」と言います。

試験用の state ([make_gcp_state.py](../prototype/terraform/make_gcp_state.py)) は、3 つの形をすべて使います。provider の文書と schema が、属性ごとの形を決めていないからです。

### T3 で写さないもの

対応表にないリソースは、T1 と同じく `// not modeled:` に並べます。T3 の後に回すものは次のとおりです。

- **HA VPN、Classic VPN、Cloud Interconnect、VPC ネットワークピアリング、Cloud Router の BGP。** T2 の GCP 版で、別の段 (T3b) にします。組み込みの型は `HaVpn` と `ClassicVpn` があります。
- **リードレプリカ (`master_instance_name` のある Cloud SQL)。** `// note:` に残します。
- **ネットワークエンドポイントグループ (NEG) のバックエンド、ターゲットプール。** バックエンドのメンバーを決められないので、`// note:` に残します。
- **マネージドインスタンスグループのインスタンス。** state にないので、ロールのメンバーは空です。`check` は `RoleUnderfilled` のエラーで気づかせます。T1 の Auto Scaling と同じ読みです。インスタンステンプレートからサブネットは分かりますが、ロードバランサーの `attaches` には使いません。テンプレートは、インスタンスがあることを示さないからです。
- **ファイアウォールのルール。** T3 では範囲の外でした。侵害耐性の S2b で `Firewall` と `guardedBy` に写します ([compromise.md](./compromise.md#s2b-gcp-からの生成))。ファイアウォールポリシー、ターゲットプール、TCP と SSL のプロキシのリソースは、`// not modeled:` に残ります。

### T3 の食い違いの検査

T1 と同じ項目を比べます。`in`、`partOf`、`attaches`、`routes`、ロールのメンバーのゾーンの集合、型です。

- **型の選び方の食い違いは `DriftKind` です。** T2 の Transit Gateway の Multi-AZ と同じ扱いを、3 つの組に広げます。インスタンス (`GceInstance`、`GceMemoryOptimizedInstance`)、ロードバランサー (`CloudLoadBalancing`、`CloudLoadBalancingStandardTier`)、Cloud SQL の HA (`CloudSqlEnterpriseHa`、`CloudSqlEnterprisePlusHa`) です。宣言の型が state の選ぶ型を継ぎ、組のほかの型を継がなければ、合っているとします。
- **`scope`、`switchover`、`replication`、`mode` は比べません。** `scope` は型と転送ルールの種類で決まり、ほかの 3 つは利用者が書き換えてよい値です。
- [試作](../prototype/terraform/gcp_import.py) の state を次のように書き換えて、診断を確かめます。

| state の書き換え | 診断 |
|---|---|
| `google_compute_instance.bastion` を消す | `DriftMissing` 1 つ |
| `google_compute_instance.app["a"]` の `machine_type` を `m3-ultramem-32` にする | `DriftKind` 1 つ |
| `google_sql_database_instance.orders` の `edition` を `ENTERPRISE_PLUS` にする | `DriftKind` 1 つ |
| `google_sql_database_instance.orders` の可用性を `ZONAL` にする | `DriftKind` 1 つ |
| `google_compute_forwarding_rule.batch` の `network_tier` を `STANDARD` にする | `DriftKind` 1 つ |
| NAT の `source_subnetwork_ip_ranges_to_nat` を `ALL_SUBNETWORKS_ALL_IP_RANGES` にする | `DriftMismatch` 1 つ (`SubnetworkWeb` の `routes`) |
| ネットワークの `delete_default_routes_on_create` を真にする | `DriftMismatch` 2 つ (`SubnetworkApp` の `routes`、`InstanceBastion` の `attaches`) |
| タグのない `0.0.0.0/0` の経路 (次ホップは IP、優先度 500) を足す | 上と同じ 2 つ |
| `google_compute_instance_group.app["b"]` の `instances` を空にする | `DriftMismatch` 1 つ (`BackendServiceApp` のメンバーのゾーン) |
| `google_compute_instance` を 1 つ足す | `DriftUnmodeled` 1 つ |

### T3 の例

[試作](../prototype/terraform/gcp_import.py) は、[gshop.tf](../prototype/terraform/gshop.tf) の state から生成します。state は、T1 と同じく、GCP のプロジェクトを使わずに作りました。`terraform plan -refresh=false` (provider 7.x、ダミーのアクセストークン) の本物の出力に、[make_gcp_state.py](../prototype/terraform/make_gcp_state.py) が ID と参照を埋めたものです。

生成したモデルに、手で書いた接続と、マネージドグループのメンバーを 1 つ足すと、`check` はエラーなしで通りました。`paths` と最小カットセットは次のとおりです。

| 接続 | 道 | 最小カットセット |
|---|---|---|
| app (a、外部 IP なし) → 決済 | `SubnetworkApp -> RouterNatNat -> Internet` | {AsiaNortheast1}、{RouterNatNat} |
| bastion (外部 IP あり) → 決済 | `Internet` | なし |
| 利用者 → グローバル LB | `Internet` | なし |
| グローバル LB → app (a) | `SubnetworkApp` | {AsiaNortheast1} |
| app (a) → DB スタンバイ | `SubnetworkApp -> local(NetworkShop) -> NetworkShop` | {AsiaNortheast1} |
| app (a) → 公開 IP の Cloud SQL | `SubnetworkApp -> RouterNatNat -> Internet` | {AsiaNortheast1}、{RouterNatNat} |
| app (a) → 内部 LB | `SubnetworkApp` | {AsiaNortheast1} |

- 外部 IP のない app は、Cloud NAT を単一障害点として持ちます。bastion は NAT を通りません。
- タグ `proxy` の経路は `// note:` に残り、どの道にも現れません。
- マネージドグループのロール `RegionBackendServiceBatch` は、手でメンバーを足すまで `RoleUnderfilled` のエラーです。

### 骨組みへの波及

T1 と T2 の生成と `drift` は、AWS だけを前提にした所があります。T3 で次のように広げます。AWS の state の生成結果と `drift` の出力は、1 バイトも変えません。

- **組み込みの型は、自分のモジュールを持ちます。** `import` の行は、モジュールごとに 1 行です。
- **ゾーンのリージョン。** AWS ではリソースの `region` から取ります。GCP では、ゾーンの名前から取ります。
- **`in` のない宣言。** VPC ネットワークとグローバルのロードバランサーは `in` を書きません。`drift` は、`in` がないことも値として比べます。
- **参照の解決。** `id` に加えて、前を除いた `self_link` でも引きます。AWS の ID は `https://` で始まらないので、引き方は変わりません。
- **型の組。** `DriftKind` を読む Multi-AZ の組を、2 つ以上の型の組に広げます。

### T3 で解釈した点

<!-- constrained-by #t3-gcp -->
<!-- constrained-by #t1-で解釈した点 -->

この文書が定めていなかったり、試作と食い違ったりした点を、T3 の実装で次のように読みました。迷ったところは、証明できるものが少ない読みにしました。T1 と T2 の解釈は、ここに書かない限り、そのままです。「T3 の食い違いの検査」の表の 10 の書き換えは、実装で動かして、診断の数と宣言も書いたとおりになりました。「T3 の例」の表の道と最小カットセットも、サンプルで同じになりました。

**入力**

- 数値の属性のうち、整数だけを読みます。経路の `priority` に要るためです。T1 の「数値は読まない」は、整数でない数値と `null` についてだけ残ります。AWS の規則は数値を読まないので、AWS の生成結果は変わりません。
- `priority` のない経路は、provider の既定の 1000 とします。`delete_default_routes_on_create` がない、または偽のネットワークは、システムの既定の経路を持つとします。provider の既定の値です。
- 既定のインターネットゲートウェイは、`next_hop_gateway` が `default-internet-gateway` そのものか、`/default-internet-gateway` で終わる URL のときです。
- ゾーンのリージョンは、名前の末尾の `-` と小文字 1 字を除いたものです。末尾がその形でないゾーンは、リージョンが決まらないので、属性のない state と同じくエラーにします (終了コード 1、標準出力は空)。
- `machine_type` は、`/` のあとの最後の部分で判定します。provider は名前で書きますが、URL で書かれても同じ型になるようにするためです。
- `load_balancing_scheme` のない転送ルールは、provider の既定の `EXTERNAL` とします。
- Cloud SQL の可用性 (`effective_availability_type` と `availability_type`) がどちらもなければ、`ZONAL` と同じに扱います。冗長を主張しない側です。`ipv4_enabled` は、真のときだけ `Internet` に付けます。
- ネットワークインターフェースに `network` がなければ、サブネットの `network` を使います。

**参照の解決**

- `id` と `self_link` の両方を、前の `https://www.googleapis.com/compute/<バージョン>/` を除いて引きます。AWS の ID も同じ表で引きますが、前が付かないので、引き方は変わりません。同じ値を 2 つのリソースが持てば、state で先のものです。
- 解決できない参照の `// note:` は、AWS と同じ形 (`<リソース>: <属性> <参照> is not in the state`) です。別の型のリソースを指すときは、`which is not an <型>` に、許す型を ` or ` でつないで書きます。
- 試作は、多くの参照を、解決できなければ黙って捨てます。インスタンスのサブネット、Cloud SQL の `private_network`、NAT の `subnetwork[]`、URL マップのサービス、インスタンスグループの `instances` などです。この文書に合わせて、どれも `// note:` に残します。ネットワークが state にない経路も、`// note:` に残します (試作は読みません)。
- 1 か所で解決した参照を、別の規則がもう一度引くとき (NAT のルーターのネットワークをサブネットの規則で引く、など) は、2 つ目の `// note:` を書きません。同じ原因の note を重ねないためです。

**生成の出力**

- 名前は、型から `google_compute_` を、なければ `google_` を除いて作ります。`google_compute_router_nat.nat` は `RouterNatNat`、`google_sql_database_instance.orders` は `SqlDatabaseInstanceOrders` です。試作と同じです。
- `gcp` の組み込みの型の名前は、state に `google_` のリソースがあるときだけ、使い切ったものとして扱います。いつも扱うと、`aws_vpc.network` の宣言の名前が `VpcNetwork` から `VpcNetwork2` に変わり、AWS の生成結果が変わるためです。
- 宣言の順は、AWS の型のあとに、VPC ネットワーク、サブネット、Cloud NAT、バックエンドサービス (グローバル、リージョンの順)、インスタンス、転送ルール (グローバル、リージョンの順)、Cloud SQL です。試作と同じ順です。
- `// note:` の順も試作と同じです。規則の順に書き、バックエンドサービスのメンバーについての note (マネージドグループ、インスタンスグループでないバックエンド、state にないインスタンス) は、全部の note のあとです。ネットワークが state にない経路の note は、先頭です。Cloud SQL の HA では、切り替えの note がメンバーのゾーンの note より先です (RDS とは逆で、試作の順です)。
- 項目の順は、グローバルのロードバランサーが `label`、`scope`、`attaches`、`terraform`、Cloud SQL の HA のロールが `needs`、`mode`、`switchover`、`replication` です。
- `scope: "global"` は、この文書のとおりグローバルの転送ルールに書きます。試作は書きません。試作との比較は、`cidr` と同じく `scope` を除きます。
- グローバルの転送ルールは、`network_tier` によらず `CloudLoadBalancing` です。試作は `STANDARD` なら `CloudLoadBalancingStandardTier` にしますが、この文書の型の表に従いました。
- ルーターが state にない Cloud NAT も、宣言を作ります。`in` は NAT 自身の `region` (ルーターを引くのに使うリージョンと同じ)、`attaches` は `Internet` だけです。どのサブネットも受け持たず、`// note:` が理由を言います。試作は宣言を作りません。宣言がなければ、`drift` はその NAT を比べられず、`DriftUnmodeled` にもできないためです。
- `source_subnetwork_ip_ranges_to_nat` が 3 つの値のどれでもない NAT は、どのサブネットも受け持たないとして、`// note:` に残します。
- サブネットを名前に持たないネットワークインターフェース、`subnetwork` を持たない内部の転送ルール、バックエンドサービスもターゲットも持たない転送ルール、ネットワークが state にない外部 IP は、それぞれ `// note:` に残します。
- 中身のない `attaches` は書きません (試作は `attaches: []` と書きます)。
- ネットワークにインターネットへの既定の経路の候補が 1 つもない (`delete_default_routes_on_create` が真で、経路もない) ときは、ネットワーク自身には `// note:` を書きません。試作と同じです。それで経路を失うサブネットとインスタンスの note が、理由を言います。
- マネージドインスタンスグループの `// note:` は、それを使うバックエンドサービスの note として書きます。どのバックエンドサービスにも使われないマネージドグループは、何も書きません。メンバーのないロールがないので、気づかせるものがないためです。
- リードレプリカは、`// note:` だけで宣言を作らず、`DriftUnmodeled` の対象にもしません。T2 の「写さないもの」と同じ扱いです。

**食い違いの検査**

- **`Internet` への接続:** T1 は「アドレスのない宣言への参照は比べない」として、`Internet` を比べませんでした。この表の「`InstanceBastion` の `attaches`」は、`Internet` を比べないと出ません。そこで、GCP の宣言 (Cloud NAT、インスタンス、転送ルール、Cloud SQL) に限って、`Internet` に付くかどうかを比べます。モデルの `Internet` は、`terraform` を持たない `Internet` という名前のネットワークです。生成したファイルがそう書きます。名前を変えると、GCP の宣言は `Internet` に付かないものとして比べられます。AWS の宣言は、これまでどおり比べません。メッセージは、`attaches` の並びの末尾に `Internet` を足して書きます。
- **バックエンドサービスのメンバーのゾーン:** T1 は、アドレスのないメンバー (RDS のメンバー) のゾーンだけを比べ、`fulfils` を比べませんでした。この表の「`instance_group.app["b"]` の `instances` を空にする」は、それでは出ません。バックエンドサービスについてだけ、`terraform` を持つメンバー (インスタンス) のゾーンの集合を、state のインスタンスグループが示すインスタンスのゾーンの集合と比べます。モデルの側のゾーンは、モデルのメンバーの `in` です。`terraform` を持たないメンバー (マネージドグループに手で足したもの) は比べません。比べると、手でメンバーを足したサンプルが食い違いになるためです。state にないメンバーと、モデルが書かないインスタンスは、T1 と同じく除いて比べます。T1 のターゲットグループは、これまでどおり比べません。
- **型の組:** 「宣言の型が state の選ぶ型を継ぎ、組のほかの型を継がなければ合っている」を文字どおり読むと、型の組のどれも継がない宣言 (根の `Component` で書いた Transit Gateway) が、state が `TransitGateway` を選ぶときに `DriftKind` になります。T2 の実装はこれを食い違いにしておらず、T1 も「`Ec2Instance` を `Component` に書き換えても食い違いにしない」としています。「AWS の `drift` の出力は 1 バイトも変えない」と合わせるため、組のどれも継がない宣言は、state が組の既定の型 (属性が何も主張しないときに選ぶ型: `TransitGateway`、`GceInstance`、`CloudLoadBalancing`、`CloudSqlEnterpriseHa`) を選ぶときだけ合っているとしました。既定でない型を state が選べば、`DriftKind` です。
- `DriftKind` のメッセージは、組の型を、既定でない型を先にした順に見て、「継ぐのに state が選ばない」か「継がないのに state が選ぶ」最初の型を挙げます。T2 の Transit Gateway のメッセージは、この順で前と同じになります。
- `in` は集合で比べるので、`in` のない VPC ネットワークとグローバルのロードバランサーに `in` を足すと、`in: model [...], state []` の食い違いです。
- `bounds:` の行は変えていません。比べる項目に `Internet` とバックエンドサービスのメンバーが加わりましたが、行を変えると AWS の `drift` の出力が変わるためです。
- 「可用性を `ZONAL` にする」書き換えは、`effective_availability_type` と `availability_type` の両方を変えます。前者を先に読むからです。
- 「タグのない `0.0.0.0/0` の経路 (次ホップは IP、優先度 500)」は、優先度を読まなくても、システムの経路 (1000) と同じ優先度になるので同じ診断が出ます。優先度を読むことは、優先度 1500 の同じ経路を足しても食い違いにならないことで確かめます。

**サンプルとテスト**

- [samples/terraform-gcp](../samples/terraform-gcp/) は、生成したファイルと `intent.infra` の 2 つで 1 つのモデルです。決済の端点は `scope: "external"` の外部のコンポーネントです。マネージドグループのロールのメンバーは、ゾーン a に置き、サブネット `app` に付けた `BatchA` を手で書きました。`check` はエラーも警告もなく通ります。
- 接続の `label` は、「T3 の例」の表の 1 列目と同じにしました。テストは表を読み、`label` で接続を引いて、道と最小カットセットを比べます。
- 試作の出力との比較は、T2 と同じ項目で行い、`scope` を除きます。`// note:` は、順も含めて試作と同じです。`scripts/gen-oracle.sh` は `gcp_import.py` を `-I` で動かします。同じディレクトリから何も読まないためです。

## 入口と転送先

<!-- constrained-by ./compromise.md#s2a-aws-からの生成 -->
<!-- constrained-by ./compromise.md#s2b-gcp-からの生成 -->
<!-- constrained-by ./terraform-flow.md#置き方 -->

**問題:** S2a と S2b で、ロードバランサーは転送先のロールを `forwardsTo` に持ちます。`forwardsTo` は侵害の道だけに使う項目で、可用性の計算は読みません。このため、生成したロードバランサーは、転送先が全部止まっても止まりません。12 の構成で試したところ ([patterns/README.md](../prototype/terraform/patterns/README.md))、ロードバランサーを使う構成のすべてで、手で `requires` を書かないと判定が実際より強く出ました。たとえば `gcp-global-lb-2region` では、データベースのある東京リージョンを失っても `survives(Shop, LoseTokyo)` が `met` になります。手で書いた構成は、どれも同じ形で直していました。ロードバランサーを `override` して `requires` に転送先を足し、サービスが依存するためのロールを 1 つ足して、それを `fulfils` に書く形です。

**規則:** `forwardsTo` を持つロードバランサー (`aws_lb`、`google_compute_forwarding_rule`、`google_compute_global_forwarding_rule`。モジュールの中のものも含む) の宣言に、次の 2 つを足します。

| 足すもの | 書き方 |
|---|---|
| 転送先への依存 | `requires` に、`forwardsTo` と同じロールを同じ順で書く。項目は `forwardsTo`、`keepsSource`、`passthrough` の後、`fulfils` の前 |
| 入口のロール | 宣言のすぐ後の行に `const <名前>Entry: Role = { label: "<アドレス> (entry)", needs: 1 }`。ロードバランサーの `fulfils` の末尾にこのロールを足す。`fulfils` がなければ、`terraform` の前に `fulfils: [<名前>Entry]` を書く。名前が重なれば、ほかの宣言と同じく末尾に番号を付ける |

サービスは、入口のロールに依存します。

```ts
// intent.infra
const Shop: Service = { label: "shop", slo: 99.95, requires: [UserIn, GlobalForwardingRuleWebEntry] }
```

- **転送先が複数:** URL マップやリスナーの規則で、ホストやパスごとに転送先を分けるロードバランサーです。どの要求がどの転送先に行くかは、サービスの側の事情で、state からは分かりません。生成器はすべての転送先を `requires` に書きます。判定は弱い側に倒れ、実際より強くは出ません。その旨の `// note: <アドレス>: ...` を、ほかのすべての `// note:` の後、`// not modeled:` の前に書きます。一部の転送先だけに依存させたいときは、`intent.infra` で `override` します。
- **入口のロールを作る理由:** サービスの `requires` は、ロールと接続だけを受けます。ロードバランサーは部品なので、サービスが直接は依存できません。入口のロールがないと、手で書く側は、依存するためだけにロードバランサーを `override` することになります。`override` は宣言を丸ごと書き直すので、生成し直すたびに、写した値の変化を手で追うことになります。
- **依存を部品に置く理由:** ロールに `requires` を置く形 (`<名前>Entry: Role = { needs: 1, requires: [...] }`) も考えました。こちらは採りません。ロードバランサーを `override` して `fulfils: [primary(Web)]` のような手書きのロールに入れたとき、そのロールは転送先に依存しなくなるためです (`aws-multiregion-dr` がこの形です)。部品に置けば、部品がどのロールを果たしても、転送先への依存が付いて回ります。
- **Cloudflare のゾーン:** 対象にしません。ゾーンの `forwardsTo` は、DNS の記録とロードバランサーのロールです。それらのロールは、すでにゾーンの入口のロールに `requires` を持ちます ([cloudflare.md](./cloudflare.md#c2-terraform-からの生成))。Cloudflare の後ろの AWS や GCP のロードバランサーは、この規則で転送先に依存します。Cloudflare のロールの依存は、その部品を通して付きます。
- **`override` との関係:** ロードバランサーを `override` するなら、生成した `requires` と `fulfils: [<名前>Entry]` も書き写します。書き写さないと、入口のロールのメンバーがなくなり、`check` が `RoleUnderfilled` で止まります。黙って判定が強く出るより、止まる方を選びました。
- **`drift`:** 変わりません。`requires` と `fulfils` は、[食い違いの検査](#食い違いの検査)で比べない項目です。入口のロールは `terraform` を持たないので、比べる宣言になりません。
- **残る限界:** サービスが接続 (`UserIn: Flow = { from: Internet, to: <ロードバランサー> }`) だけに依存し、入口のロールに依存しないと、判定は今も強く出ます。接続の可用性は、経路の上の部品が止まるかどうかだけを見て、その部品の `requires` を見ないためです。この意味は言語の全体に関わるので、この段では変えません。

## 段階

1. **T1 (実装済み):** 上の対応表、`import terraform`、`drift`、`terraform` の項目、文字列のエスケープ。
2. **T2 ハイブリッド接続と VPC 間 (実装済み):** [上の節](#t2-ハイブリッド接続と-vpc-間)。VPN ゲートウェイ、Site-to-Site VPN、Direct Connect、VPC ピアリング、Transit Gateway と、宛先の CIDR をネットワークに対応させる規則、項目 `cidr`。Transit Gateway で終わる VPN と専用線、Transit Gateway の独自の経路表は、T2 の後に回します。
3. **T3 GCP (実装済み):** [上の節](#t3-gcp)。VPC ネットワーク、サブネット、Cloud NAT、インスタンス、バックエンドサービス、ロードバランサー、Cloud SQL。
4. **入口と転送先 (P21、実装済み):** [上の節](#入口と転送先)。ロードバランサーと転送ルールの `requires` と入口のロール。T1 から T3 のどれにも重ねて当たります。
5. **T3b GCP のハイブリッド接続:** HA VPN、Classic VPN、Cloud Interconnect、VPC ネットワークピアリング、Cloud Router の BGP。
6. **T4 `plan` の読み込み:** 式を評価せずに参照を確定できる場合 (添字のない参照、`count.index` と `each.key` だけの添字) に限って、適用前の構成も読みます。確定できない参照はエラーにします。

Cloudflare のリソース (`cloudflare_*`) の生成と食い違いの検査は、[cloudflare.md](./cloudflare.md#c2-terraform-からの生成) が定めます (C2、実装済み)。生成するファイルの `import` の行は、`aws`、`gcp`、`cloudflare` の順です。

## 範囲に入れないもの

- HCL の読み込みと式の評価。Terraform 自身が評価した state を読みます。
- Auto Scaling グループのインスタンス、ECS のタスクなど、state にない実行時の実体。
- セキュリティグループ、ネットワーク ACL ([network.md](./network.md#範囲に入れないもの) と同じ)。
- 生成し直したときの、手の変更との行単位のマージ。手の変更は `intent.infra` に置き、`generated.infra` は丸ごと書き直します ([terraform-flow.md](./terraform-flow.md#置き方))。
