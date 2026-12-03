# プロファイルと組み込みプリセット

<!-- constrained-by ./design.md#slaslo見積もりの区別 -->
<!-- constrained-by ./language-reference.md#稼働確率の決まり方 -->

この文書は、ノードの値の定義をまとめて名前を付け、複数のノードから参照する仕組みを定めます。あわせて、AWS と GCP の代表的なサービスの値をプリセットとして同梱する方針を定めます。

## 目的

同じ種類のサービスを使う部品は、同じ契約値を持ちます。いまは部品ごとに `sla 99.95` を書き写すので、改定に追従するときに漏れが出ます。値の出典もモデルに残りません。

- 値の定義を `profile` として 1 か所に書き、`from` で参照します。
- ベンダーが公表する値は、組み込みモジュール `aws` と `gcp` のプロファイルとして同梱します。モデルは `import aws` と書いて参照します。
- プロファイルには出典 (`source`) と確認日 (`as_of`) を書けます。組み込みプロファイルでは必須です。

## 言語への追加

### `profile` 宣言

```text
profile SmallVm "社内標準の VM" of component
  type vm  sla 99.5  mtbf "720h"  mttr "45m"
  source "社内運用記録 2026 上期"  as_of "2026-07-01"
```

- 形は他の宣言と同じ `<kind> <Id> "Label" [clause value]...` です。
- `of` は必須で、値は `component`、`role`、`domain` のどれかです。参照できる宣言の kind を決めます。
- 書ける節は、`of` の kind が持つ節から `description` を除いたものに、`source` と `as_of` を足したものです。`of` の kind にない節は `UnknownClause` です。
- `source` は文字列です。`as_of` は `"2026-12-03"` の形の日付の文字列です。どちらも検査は読みません。
- プロファイルはノードではありません。基本事象にならず、構造関数にも、`OrphanComponent` などの検査にも現れません。
- プロファイルの Id は、他の宣言と同じ名前空間にあります。

### `from` 節

```text
import aws

component Db1 "RDS (1a)" type rdbms  from aws.RdsSingleAz  mtbf "2000h" mttr "1h"
role Database "注文 DB"  needs 1  mode failover  switchover "60s"  from aws.RdsMultiAz
```

- `from` は `component`、`role`、`domain` に書ける節です。値は、同じモデルのプロファイルの Id か、`import` したモジュールのプロファイルの修飾名 (`aws.RdsMultiAz`) です。
- 宣言の節は、プロファイルの節に宣言自身の節を重ねたものになります。両方にある節は宣言の値を使います。
- プロファイルの `of` と宣言の kind が違えば `WrongKind` です。名前がなければ `UnknownReference` です。修飾名のモジュールを `import` していなければ、`UnknownReference` に `import <module>` の追加を促すメッセージを付けます。
- プロファイルから受け継いだ値が型に合わないなどの誤りは、`from` の位置で報告します。
- `profile` には `from` を書けません (`UnknownClause`)。プロファイルの継承は v1 に入れません。

### `import` と組み込みモジュール

- `import <module>` は、組み込みモジュールを読み込みます。v1 の組み込みモジュールは `aws` と `gcp` です。それ以外の名前は新しいエラー `UnknownModule` です。
- 組み込みモジュールは `presets/<module>.infra` に置き、バイナリに埋め込みます。診断のパスは `<builtin>/<module>.infra` です。
- 組み込みモジュールが持てるのは `module` と `profile` だけです。その Id は修飾名でだけ参照でき、モデルの名前空間には入りません。
- `import` のないモデルは組み込みモジュールを読みません。既存のモデルの出力は変わりません。
- 利用者が書いたファイルを `import` で読む仕組みは、v1 に入れません。利用者のプロファイルは、ディレクトリにまとめて読み込むモデルの 1 ファイル (`profiles.infra` など) に置けば、修飾なしで参照できます。モジュール単位の名前空間は [roadmap.md](./roadmap.md#後続の課題) の別の課題です。

## プリセットに入れる値

<!-- constrained-by ./design.md#slaslo見積もりの区別 -->

プリセットに入れるのは、ベンダーが SLA の文書で約束している値と、`type` だけです。

| 節 | 入れるか | 理由 |
|---|---|---|
| `sla` | 入れる | SLA の文書に月間稼働率として書かれている |
| `type` | 入れる | 種別の名前で、計算は読まない |
| `source`、`as_of` | 必ず入れる | 改定に追従するための出典と確認日 |
| `estimate`、`mtbf`、`mttr` | 入れない | ベンダーは公表していない。推測で埋めると、根拠のない数値が判定に混ざる |
| `switchover`、`mode`、`needs` | 入れない | 構成で決まる値で、契約値ではない。フェイルオーバー時間の「典型値」も保証ではない |

### 値の確かめ方

- 値は記憶から書きません。各サービスの SLA ページを取得し、その URL を `source` に、取得した日を `as_of` に書きます。
- ページで値を確かめられなかったサービスは、プリセットに入れません。
- SLA が構成や階層で変わるサービスは、構成ごとに別のプロファイルにします。例: ストレージクラス、エディション、単一ゾーンと複数ゾーン。

### 適用単位と `of`

SLA がどの単位の稼働を約束しているかで、`of` を決めます。

- 1 つのリソースに対する SLA (単一インスタンス、単一 AZ のデータベースなど) は `of component` にします。
- 複数ゾーンにまたがる構成全体に対する SLA (Multi-AZ のデータベース、複数ゾーンに置いたインスタンス群など) は `of role` にします。その構成を表すロールの `sla` に当たります。ラベルに構成を書きます。
- ゾーンやリージョンについて公表された SLA はないので、`of domain` の組み込みプロファイルはありません。

複数ゾーン構成の SLA を `component` に付けると、`--basis sla` でその部品がゾーンの故障を吸収し、ゾーンの判定が `VacuousUnderSla` になります。`of role` にしておけば、この取り違えを `WrongKind` で止められます。

### 既定の基底での振る舞い

組み込みプロファイルには `estimate` も `mtbf` もありません。プロファイルの値だけを持つ部品は、既定の `--basis estimate` で確率を持たず、その部品を台に含む稼働率と SLO の判定は `not decided` になります。`sla` を見積もりの代わりに使うことはしません。数値の欠けを埋めない方針 ([language-reference.md](./language-reference.md#稼働確率の決まり方)) と同じです。

見積もりで計算するには、宣言で `estimate` か `mtbf` と `mttr` を書き足します。

```text
component Db1 "RDS (1a)" from aws.RdsSingleAz  mtbf "2000h" mttr "1h"
```

`--basis sla` では、プロファイルの値だけで計算できます。

### サンプルでの結果

`samples/presets/checkout-aws.infra` は、`samples/checkout/checkout-fixed.infra` の契約値を `aws` のプリセットに置き換えたモデルです。見積もりの値は元のまま、`from` の隣に書いています。

| 基底 | 稼働率 | SLO 99.9% | `survives(Checkout, LoseAz1)` | `tolerates(Checkout, 1).over(zone)` |
|---|---|---|---|---|
| `estimate` | 99.93809% | met | met | met |
| `sla` | 99.88644% | unmet | not decided (`VacuousUnderSla`) | not decided (`VacuousUnderSla`) |

`estimate` 基底の値は、元のモデルと同じです。NAT ゲートウェイの `estimate` を消すと、稼働率と SLO は `not decided (no figure for NatA, NatB)` になります。

## 同梱しているプリセット

`aws` に 29 件、`gcp` に 33 件あります。値はすべて、2026-12-03 に各社の SLA ページから取得した文面で確かめました。一覧は `infracle presets` で見られます。各値の引用文と URL、入れなかったサービスとその理由は [presets/SOURCES.md](../presets/SOURCES.md) にあります。

- 契約がゾーンやリージョンをまたぐ配置を条件にしているものは `of role` です。例: EC2 のリージョン単位、ELB、RDS、Aurora、ElastiCache の Multi-AZ、Compute Engine の複数ゾーン、Cloud SQL の HA、DynamoDB のグローバルテーブル、Spanner と Firestore のマルチリージョン。
- リージョン単位やプロジェクト単位で測り、ゾーンを条件にしないマネージドサービスは `of component` です。例: DynamoDB、S3、Lambda、Cloud Run、Pub/Sub、Cloud Storage、Cloud NAT。これらをゾーンのドメインに `placed` すると、`--basis sla` でそのゾーンを吸収します。リージョンのドメインに置いてください。
- AWS のページのいくつかは、約束を返金の表でだけ示します。「Less than X%」の最初の行の X を約束の値として読みました。
- GCP の表は「Cloud Regions (excluding Stockholm)」の値です。ストックホルムの値や GovCloud の値は入れていません。
- Route 53 と Cloud DNS は `sla 100` です。`--basis sla` では故障しない事象になります。
- 入れなかったもの: SLA の対象から外されている構成 (Cloud SQL の単一ゾーン、共有コアなど)、ページに値のない構成 (Memorystore Basic Tier)、旧世代や代表的でないもの (ElastiCache の旧世代 Multi-AZ、Pub/Sub Lite など)。

## CLI

`infracle presets [<module>]` は組み込みプロファイルを一覧します。モジュールを省くとすべてを出します。各行は修飾名、`of`、ラベル、節の値、`source`、`as_of` です。

## 検証

- 展開の等価性: `from` を使うモデルと、同じ値を直接書いたモデルで、`check`、`avail`、`cuts`、`verify` の出力が両方の基底で一致する。
- 既存のサンプルと照合用の出力が、バイト単位で変わらない。
- すべての組み込みモジュールが、診断なしで読み込める。すべての組み込みプロファイルが `source` と `as_of` を持ち、`as_of` は日付として読める。
- 誤りの例: 未定義のプロファイル、`import` していない修飾名、未知のモジュール、kind の違う参照、`profile` の `from`、受け継いだ値の型の誤り。それぞれ 1 つの診断になる。
