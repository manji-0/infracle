# Terraform と付き合う流れ

<!-- derived-from ./terraform.md#コマンド -->
<!-- constrained-by ./variants.md#置ける場所 -->
<!-- constrained-by ./terraform.md#食い違いの検査 -->

この文書は、Terraform で作る構成について、モデルを置く形と、構成が変わるたびにモデルを追従させる手順と、CI での検査を定めます。何をどの宣言に写すかは [terraform.md](./terraform.md)、[cloudflare.md](./cloudflare.md#c2-terraform-からの生成)、[compromise.md](./compromise.md#s2a-aws-からの生成) が定めます。この文書は、その上の使い方だけを決めます。

## 問い

- 構成が変わったら、モデルをどう直すか。
- 手で足した数値、サービス、接続、検査を、直すたびに失わずに済むか。
- CI で、モデルが今の構成とずれていないことと、検査を満たすことを、どう確かめるか。

これまでの手順では、生成は 1 度きりで、そのあとは `drift` の診断を読んで、生成したファイルを手で直していました。生成器は宣言の書き方を知っているのに、生成し直すと手の変更を上書きするので、使えませんでした。

## 全体の構成

Terraform 連携は、state を読んで宣言を写す生成器と、写した宣言を state と比べる `drift` の組です。何を写すかは、クラウドと検査の種類ごとに段に分けて、それぞれの文書が定めます。この文書は、その上の使い方を定めます。

| 段 | 写すもの | 定める節 | 状態 |
|---|---|---|---|
| T1 | AWS の配置、ネットワーク、経路、冗長構成 | [terraform.md の T1](./terraform.md#対応表-t1aws) | 実装済み |
| T2 | AWS のハイブリッド接続と VPC 間 | [terraform.md の T2](./terraform.md#t2-ハイブリッド接続と-vpc-間) | 実装済み |
| T3 | GCP の配置、ネットワーク、経路、冗長構成 | [terraform.md の T3](./terraform.md#t3-gcp) | 実装済み |
| C2 | Cloudflare のゾーン、DNS、ロードバランサー | [cloudflare.md の C2](./cloudflare.md#c2-terraform-からの生成) | 実装済み |
| S2a、S2b、S2c | 侵害の道: ファイアウォールと転送先 (AWS、GCP、Cloudflare) | [compromise.md の S2a](./compromise.md#s2a-aws-からの生成)、[S2b](./compromise.md#s2b-gcp-からの生成)、[S2c](./compromise.md#s2c-cloudflare-からの生成) | 実装済み |
| S3b、S3c | 侵害の道: キューとトピック (AWS、GCP) | [compromise.md の S3b](./compromise.md#s3b-aws-からの生成)、[S3c](./compromise.md#s3c-gcp-からの生成) | 実装済み |
| 流れ | モデルの置き方、生成し直し、CI | この文書 | 実装済み (P20) |
| 入口 | ロードバランサーの入口のロールと、転送先への依存 | [terraform.md の入口と転送先](./terraform.md#入口と転送先) | 実装済み (P21) |
| T3b | GCP のハイブリッド接続 | [terraform.md の段階](./terraform.md#段階) | 未着手 |
| T4 | 適用前の構成 (`plan`) | [terraform.md の段階](./terraform.md#段階) | 未着手 |

どの段も、入力は同じ 1 つの state で、出力は同じ 1 つの生成したファイルです。段を足しても、この文書の置き方と手順は変わりません。

## 置き方

生成するファイルと、手で書くファイルを分けます。

```text
infra/model/
  generated.infra   infracle import terraform が書く。手で直さない
  intent.infra      手で書く。1 行目は extends "./generated.infra"
```

`intent.infra` は、`generated.infra` の変種です ([variants.md](./variants.md))。`MODEL` は置きません。コマンドには `intent.infra` を渡します。

```ts
// intent.infra
extends "./generated.infra"

// 生成した宣言に数値を足す。本体はすべて書く (override は宣言を丸ごと置き換える)
override const InstanceAppA: Ec2Instance = { label: "aws_instance.app[\"a\"]", in: ApNortheast1a,
  attaches: [SubnetPrivateA], fulfils: [LbTargetGroupApp], mtbf: 2000h, mttr: 1h,
  terraform: "aws_instance.app[\"a\"]" }

// state にないもの: 外の相手、サービス、接続、シナリオ、検査
const PayGw: Component = { label: "payment gateway", type: "external", scope: "external",
  attaches: [Internet] }
const PayA: Flow = { label: "app (1a) → 決済", from: InstanceAppA, to: PayGw }
const LoseAz1: Scenario = { label: "1a 全断", fails: [ApNortheast1a] }

survives(PayA, LoseAz1)
```

- 生成した宣言を変えるときは、`intent.infra` に `override const` で丸ごと書き直します。`generated.infra` は直しません。
- 生成した宣言を `delete` で取り除くことは勧めません。取り除いた宣言のリソースは、どの宣言も写さないものとして、`drift` が `DriftUnmodeled` を出し続けます (下の表)。
- 新しい構文は足しません。`extends`、`override`、`delete` は、変種のために入れたものをそのまま使います。
- `MODEL` を置いたディレクトリのメンバーは、`extends` を書けません ([variants.md](./variants.md#置ける場所))。手で書くものが追加だけで、`override` も `delete` も要らないなら、これまでどおり `MODEL` のディレクトリに 2 つのファイルを置く形でも構いません。`samples/terraform*` の 9 つはこの形です。

## 手順

**初めて:**

```sh
terraform show -json | infracle import terraform - -o infra/model/generated.infra
```

そのあと `intent.infra` を手で書きます。

**構成が変わるたび:** 同じコマンドで `generated.infra` を書き直し、`infracle check infra/model/intent.infra` と `infracle drift infra/model/intent.infra -` (state は標準入力) を実行します。手の変更は `intent.infra` にあるので、残ります。

**CI:**

```sh
terraform show -json > "$RUNNER_TEMP/state.json"
infracle import terraform "$RUNNER_TEMP/state.json" -o infra/model/generated.infra --check
infracle drift infra/model/intent.infra "$RUNNER_TEMP/state.json"
infracle verify infra/model/intent.infra
```

| 段 | 終了コード 1 の意味 | 直し方 |
|---|---|---|
| `import --check` | 生成し直すと `generated.infra` が変わる | `--check` を外して実行し、差分をコミットする |
| `drift` | `intent.infra` の `override` が state と合わない。または、生成し直していない | 該当の `override` を直す |
| `verify` | 検査を満たさない | 構成かモデルを直す |

`import --check` で生成したファイルが今の state と同じことを確かめたあとの `drift` は、手で書いた宣言 (`override` と、`terraform` を持つ手書きの宣言) だけを実質的に比べます。生成した宣言は、state と同じだからです。

state は秘密を含みます。CI では、ランナーの一時ディレクトリに書き、リポジトリには置きません。手元では標準入力で渡せば、ディスクに書かずに済みます。

## 生成し直しで起きること

`samples/terraform` の state を変えて確かめた結果です。テストは [terraform_flow.rs](../crates/infracle-cli/tests/terraform_flow.rs) にあります。

| state の変化 | 手で書いたものへの影響 | 出る診断 |
|---|---|---|
| リソースが増える | なし。生成した宣言が増える | なし。ロールに属さない部品なら `OrphanComponent` の警告 |
| `override` していないリソースが変わる | なし。生成し直した宣言が新しい値を持つ | なし |
| `override` したリソースが変わる | `override` が古い値のまま残る | `drift` の `DriftMismatch`。位置は `intent.infra` の `override` |
| `override` か `delete` したリソースが消える | 置き換える相手がない | `check` の `NotInBase`。位置は `intent.infra` |
| (state は変わらない) 生成した宣言を `delete` している | 取り除いた宣言のリソースを、どの宣言も写さない | `drift` の `DriftUnmodeled` (警告だが終了コード 1)。生成し直しても消えない |
| `intent.infra` が参照するリソースが消える | 参照が宙に浮く | `check` の名前の誤り。位置は `intent.infra` |

どの場合も、黙って結果が変わることはありません。手で直す場所は、いつも `intent.infra` の中です。最後の行のとおり、生成した宣言の `delete` は CI の `drift` を落とし続けるので、使いません。

**宣言の名前は、Terraform のアドレスから作ります** (`aws_instance.app["a"]` は `InstanceAppA`)。番号が付くのは、2 つのアドレスが同じ名前になるときだけです。リソースを足しても消しても、ほかの宣言の名前は、この重なりがない限り変わりません。名前が変われば、`intent.infra` の参照が上の表の最後の 2 行の誤りになります。

## コマンドに足すもの

`infracle import terraform <state> [-o <file> [--check]]`

| 指定 | 意味 |
|---|---|
| `<state>` が `-` | state の JSON を標準入力から読みます。1 行目の `// generated by ... from` には `standard input` と書きます |
| `-o <file>` | 標準出力ではなく `<file>` に書きます。生成が成功したときだけ、同じディレクトリの一時ファイルに書いてから名前を変えるので、失敗しても `<file>` は前のまま残ります。標準出力には何も出しません |
| `--check` | `-o` と一緒にだけ使えます。`<file>` に書かず、生成した中身が `<file>` と 2 行目から先までバイト単位で同じなら終了コード 0、違えば理由を標準エラー出力に出して 1 です。1 行目は比べません。1 行目の `from` のあとは state の渡し方 (ファイルの名前か `standard input`) で変わり、モデルの中身ではないからです |

- `-o` の先にファイルがあって、その 1 行目が `// generated by infracle import terraform` で始まらなければ、書かずに終了コード 1 です。手で書いたファイル (`intent.infra`) を取り違えて上書きしないためです。`--check` でも同じです。
- 空のファイルは、ないものとして扱います。`> generated.infra` で受けて生成に失敗すると、空のファイルが残るからです。
- `--check` で `<file>` がないか空なら、終了コード 1 です。
- `-o` を使わなければ、出力はこれまでと 1 バイトも変わりません。

`drift` の `<state>` も、`-` なら標準入力から読みます。

## 決めた点

- **terraform を呼ぶコマンドは作りません。** `terraform show -json` を標準入力で渡せば、1 行で足ります。infracle が terraform を呼ぶと、作業ディレクトリ、ワークスペース、バックエンドの認証を infracle が扱うことになります。それは Terraform の側の仕事です。
- **生成したファイルが手で直されたことは、検出しません。** 検出するには、生成したときの中身の指紋をファイルに書く必要があり、9 つのサンプルの生成したファイルと、期待する出力がすべて変わります。`-o` は生成したファイルでないものを上書きしないので、取り違えは防げます。手の変更を `generated.infra` に書いても、CI の `import --check` が落ちるので、気づけます。
- **`override` は宣言を丸ごと置き換えます。** 項目だけを足す形 (数値だけを足すなど) は入れません。丸ごとの `override` は、生成し直したあとに古くなりえますが、古くなった配置は `drift` が `intent.infra` の位置で出します (上の表)。項目だけの形は、言語の変更になるので、要る例が出てから決めます。
- **意図した `delete` を、`drift` は数えたままにします。** `drift` は、state にあるのにどの宣言も写さないリソースを、黙って落とさずに出します。`delete` を「写さないと決めた」印として `DriftUnmodeled` から外すと、`drift` の意味が変わります。要る例が出てから決めます。それまで、生成した宣言は残して、使わないだけにします。
- **`MODEL` のディレクトリの形は残します。** 追加だけなら、その形でも生成し直して困りません。サンプルの 9 つを移すと、テストと snapshot の多くが変わるのに、利用者に見える違いはありません。

## 範囲に入れないもの

- 適用前の構成 (`plan`) の読み込み。[terraform.md の T4](./terraform.md#段階) です。PR の段階で検査するには、これが要ります。
- `intent.infra` を複数のファイルに分けること。変種のもとと変種は、どちらもファイル 1 つに限るからです ([variants.md](./variants.md#置ける場所))。
- 生成したファイルと手の変更の、行単位のマージ。手の変更を別のファイルに置くので、要りません。
