# infracle 言語リファレンス

<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->
<!-- constrained-by ./network.md#言語への追加 -->

この文書は `.infra` ファイルの構文と、検査器が各要素に与える意味を定めます。設計の理由は [design.md](./design.md) にあります。コマンドの使い方は [cli-reference.md](./cli-reference.md) にあります。

## ファイル

1 つの `.infra` ファイルは、`module`、`import`、`interface`、`const` の宣言と、検査の呼び出しを並べたものです。空白と改行に意味はありません。`//` から行末まではコメントです。

- 識別子は ASCII の英数字と `_` で、英字か `_` で始まります。名前空間は 1 つで、型が違っても同じ名前は宣言できません。`interface` の名前も同じ名前空間にあります。
- 文字列は `"` で囲みます。改行は含められません。日本語を書けます。`\"` は `"` を、`\\` は `\` を表します。ほかの `\` はそのままの文字です。`\"` は文字列を閉じないので、`\` で終わる文字列は `\\` で終えます。閉じていない文字列は `Syntax` です。
- 数値は `99.95` のような十進数です。符号と指数は使えません。
- 時間は `45m` のように、数値の直後に単位 (`s`、`m`、`h`、`d`) を空白なしで続けた 1 語です。引用符は付けません。
- 真偽は `true` と `false` です。

1 つのファイルは、別のモデルの変種にもできます ([`extends`](#extendsoverridedelete))。`module a.b` はファイルにつき 1 つまで書けます。`import { A, B } from "aws"` は組み込みモジュールの型を、`import { A } from "./lib/x.infra"` は利用者のライブラリの型を取り込みます。[`import`](#import-と組み込みモジュール) に書きます。複数ファイルのモデルは、ディレクトリを渡して読み込みます。ディレクトリ内の `.infra` ファイルのうち、`export interface` を持たないものは、パスの順に 1 つのモデルへ結合されます。別ファイルの `const` を参照するには、同じディレクトリに置きます。`export interface` を持つファイルは[ライブラリ](#ライブラリ)で、モデルのメンバーにならず、`import` されたときにだけ読まれます。

## 型と宣言

<!-- derived-from ./ts-syntax.md#規則 -->

宣言の形は `const <Id>: <Type> = { <field>: <value>, ... }` です。型注釈は必須です。項目は `,` で区切り、末尾の `,` は書けます。複数行にまたがれます。同じ項目を 2 回書くと `InvalidClause` です。関係は、主語になる宣言の[関係の項目](#関係の項目)で書きます。

型は名前で区別します (公称型)。形が同じでも、名前が違えば別の型です。すべての型は、組み込みの根のどれかに行き着きます。

| 型 | 何か | 項目 |
|---|---|---|
| `Domain` | 障害ドメイン。基本事象になる。階層を持たない | `label`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `description`, `in` |
| `Region`、`Zone` | `Domain` を extends した組み込みの型。階層を `"region"`、`"zone"` に固定する | `Domain` と同じ |
| `Component` | 配置されるインフラ要素。基本事象になる | `label`, `type`, `scope`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `backupInterval`, `maxRestore`, `retention`, `description`, `in`, `fulfils`, `requires`, `backsUp`, `attaches`, `guardedBy`, `forwardsTo`, `keepsSource`, `passthrough`, `deliversTo`, `senders`, `sendersAll`, `compromisable`, `address`, `terraform` |
| `Role` | コンポーネント群が果たす役割 | `label`, `needs`, `degradedBelow`, `replicas`, `spreadOver`, `mode`, `switchover`, `sla`, `fencing`, `replication`, `maxLag`, `description`, `requires`, `terraform` |
| `Service` | 利用者に見える機能 | `label`, `slo`, `window`, `rto`, `rpo`, `maxOutages`, `description`, `requires` |
| `Scenario` | 名前付きの障害集合 | `label`, `maxDetection`, `description`, `fails`, `destroys`, `corrupts` |
| `Property` | 性質。ノードではない | `label`, `holds` |
| `Network` | パケットが経路表に従って運ばれる区画 (VPC、サブネット、インターネット、オンプレミスの LAN)。`sla`、`estimate`、`mtbf`、`mttr` のどれかを書いたときだけ基本事象になる | `label`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `description`, `in`, `partOf`, `routes`, `cidr`, `terraform` |
| `Link` | 2 つのネットワークをつなぐ回線 (専用線、VPN、ピアリング)。基本事象になる | `label`, `type`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `description`, `in`, `between`, `terraform` |
| `Flow` | 端点から端点への接続 (土管)。基本事象にならず、回路のゲートになる | `label`, `description`, `from`, `to` |
| `Firewall` | 部品への接続を受け入れる規則。基本事象にならず、構造関数にも入らない。[侵害耐性](#侵害耐性) | `label`, `description`, `allows`, `allowsAll`, `terraform` |

`Zone` と `Region` のほかの階層は、`interface Rack extends Domain { level: "rack" }` のように型を作って使います。型の名前がなければ `UnknownReference`、型に許されない項目は `UnknownClause` です。上の 12 の名前 (`Region` と `Zone` を含む) は組み込みの型の名前なので、宣言や `interface` の名前にすると `NameOverlap` です。

性質は `const <Id>: Property` で書き、[性質](#性質)に書きます。性質の Id も同じ名前空間にあります。

`Network`、`Link`、`Flow` は、ネットワークと接続の型です。項目の意味と経路の選び方は [ネットワークと接続](#ネットワークと接続) に書きます。これらも根の型なので、`interface` で extends できます。

### 項目

| 項目 | 値の型 | 意味 | 既定 |
|---|---|---|---|
| `label` | 文字列 | 表示名。必須。なければ `MissingField` | なし |
| `level` | 文字列 | ドメインの階層名。宣言には書けず、型が決める。`Region` は `"region"`、`Zone` は `"zone"`。`tolerates(...).over("level")` と性質の `.over("level")` が読む。`"partition"` は分断のために予約されていて、使えない | 型による |
| `type` | 文字列 | コンポーネントの種別。計算は読まない | なし |
| `scope` | `"global"` または `"external"` | ドメインに置かないことが意図どおりであると示す。`UnplacedComponent` を抑える | なし |
| `sla` | 百分率 | ベンダー契約の稼働率。`--basis sla` の入力 | なし |
| `estimate` | 百分率 | 稼働確率の見積もり。`--basis estimate` の入力 | なし |
| `mtbf` | 時間 | 平均故障間隔。0 より大きい | なし |
| `mttr` | 時間 | 平均復旧時間。0 以上。稼働率の計算に使う | なし |
| `maxRepair` | 時間 | 故障してから稼働に戻るまでの時間の上限。0 以上。`meetsRto` と、猶予のある依存 `soft(X, g)` が読む ([delayed.md](./delayed.md))。自分で修理を約束できない事象 (クラウドのゾーン、マネージドサービス) には書かない | なし |
| `needs` | 1 以上の整数 | 稼働に必要なメンバー数。`mode: "failover"` のロールでは 1 でなければならない。`replicas` のあるロールでは、1 つのデータの複製のうち稼働に必要な数 | 1 |
| `degradedBelow` | 1 以上の整数 | 稼働しているメンバーがこの台数未満なら、`needs` を満たしていてもロールを `degraded` とする。`mode: "failover"` のロールにも書ける。`replicas` のあるロールでは、どのデータもこの数の複製が稼働していなければ `degraded`。`needs` 以上でなければならず (`DegradedBelowUnderNeeds`)、メンバー数 (`replicas` のあるロールでは `replicas`) を超えるとロールは決して `up` にならない (`DegradedBelowUnreachable`)。判定は変わらず、`survives` のレベルと `avail` の `fully up` が変わる。計算は [degraded.md](./degraded.md#言語への追加)。`--basis sla` で `sla` を持つロールは 1 つの事象に畳まれるので読まれない (`DegradedBelowUnderSla`) | `needs` |
| `replicas` | 1 以上の整数 | ロールの 1 つのデータ (ストリーム、系列、行) を、この数のメンバーに複製する。書くと `needs` と `degradedBelow` は複製の数を数える。`replicas` を超える `needs` と、複製を置く単位が `replicas` に満たないロールは `RoleUnderfilled`。`mode: "failover"` とは書けない (`InvalidClause`)。`replication` は `"sync"` だけ書ける。稼働の条件は [replicas.md](./replicas.md#稼働の条件)、データの損失は [replicas.md](./replicas.md#データの損失) | なし |
| `spreadOver` | ドメインの階層名 (`"zone"`) | `replicas` の複製を、この階層の別々のドメインに置く。各メンバーは、その階層のドメインちょうど 1 つの中になければならない (`SpreadUnplaced`)。`replicas` のないロールに書くと `InvalidClause` | なし |
| `mode` | `"failover"` | ロールの冗長方式。`failover` のとき `primary` を付けたメンバーと `switchover` が要る | なし |
| `switchover` | 時間 | プライマリの停止を検知してからスタンバイが書き込みを受けるまでの時間の上限。プライマリの故障ごとに起きる停止の長さとして `avail` のフェイルオーバー項が使い、`meetsRto` の復旧時刻も使う | なし |
| `fencing` | `true` または `false` | 昇格のとき、分断で見えない古いプライマリも確実に止められるか。`mode: "failover"` のロールにだけ書ける。`true` と書いてよいのは、止める指示が分断された同じネットワークを通らない場合だけ | `false` |
| `replication` | `"sync"`、`"async"`、`"none"` | ロールがデータを持つことと、メンバー間の複製の方式。`mode: "failover"` のロールか、メンバーが 1 つのロールか、`replicas` のロールにだけ書ける。メンバーが 1 つなら `"none"` だけ、`replicas` のロールなら `"sync"` だけ。違反は `InvalidClause`。`meetsRpo` だけが読む | なし |
| `maxLag` | 時間 | `replication: "async"` の複製の遅れの上限。0 以上。`async` に `maxLag` がなければ `MaxLagMissing`。`async` でないロール (`replication` のないロールを含む) の `maxLag` は `InvalidClause` | なし |
| `backupInterval` | 時間 | バックアップを取る間隔の上限。0 以上。`backsUp` の項目を持つコンポーネントに要る。なければ `BackupIntervalMissing` | なし |
| `maxRestore` | 時間 | バックアップが稼働してから、ロールのデータを戻し終えるまでの時間の上限。0 以上。`meetsRto` だけが読む。ない場合は上限のない事象として数える | なし |
| `retention` | 時間 | バックアップを消さずに残す時間の下限。0 以上。`corrupts` されるロールの `backsUp` のコンポーネントに要る。なければ `RetentionMissing`。`meetsRpo` と `meetsRto` が、破損したロールのバックアップを使えるかの判定に読む。計算は [corruption.md](./corruption.md#使えるバックアップ) | なし |
| `maxDetection` | 時間 | 破損が起きてから気づくまでの時間の上限。0 以上。`corrupts` を持つシナリオに要る。なければ `DetectionMissing`。`corrupts` のないシナリオに書くと `InvalidClause` | なし |
| `slo` | 百分率 | サービスの目標稼働率 | なし |
| `window` | 時間 | SLO の計測期間。0 より大きい | `30d` |
| `rto` | 時間 | 復旧時間の目標。0 以上。`meetsRto` が比べる | なし |
| `rpo` | 時間 | データ損失の目標。0 以上。`meetsRpo` が比べる | なし |
| `maxOutages` | 数値 | 年あたりの停止回数の上限。0 より大きい。小数も書ける (`0.5`)。`avail` と `verify` が、停止の回数 `F + F_sw` と比べる。計算は [outage.md](./outage.md) | なし |
| `description` | 文字列 | 説明。検査は読まない | なし |
| `holds` | 性質の形 | `Property` だけ。性質の形を 1 つ書く。必須。[性質](#性質)に書く | なし |
| `routes` | 経路表 | `Network` だけ。`{ 宛先: ホップ, ... }` の形。[ネットワークと接続](#ネットワークと接続) | なし |
| `cidr` | 文字列 | `Network` だけ。このネットワークが表す宛先の CIDR (`"192.168.0.0/16"`)。`infracle drift` だけが読み、計算は読まない。アドレスのない宛先のネットワークを、経路のキーとして state の経路の宛先と照らすために書く。値の形は検査しない。[terraform.md](./terraform.md#言語への追加-1) | なし |
| `address` | 文字列 | `Component` だけ。このコンポーネントが表すホスト名か IP アドレス (`"shop-alb-123.ap-northeast-1.elb.amazonaws.com"`)。`infracle drift` だけが読み、計算は読まない。state にない Cloudflare のオリジンを、`label` によらず state のオリジンのアドレスと照らすために書く。値の形は検査しない。[cloudflare.md](./cloudflare.md#言語への追加) | なし |
| `compromisable` | `true` または `false` | `Component` だけ。侵害の検査で、接続した攻撃者が乗っ取れる部品か。書けば `type` による既定を上書きする。[侵害耐性](#侵害耐性) | `type` が `"vm"`、`"container"`、`"function"` なら `true`、それ以外 (`type` なしを含む) は `false` |
| `keepsSource` | `true` または `false` | `forwardsTo` を持つ `Component` だけ。侵害の検査で、中継の先のファイアウォールが、中継に接続した発信元も許すか。[侵害耐性](#侵害耐性) | `false` |
| `passthrough` | `true` または `false` | `forwardsTo` を持つ `Component` だけ。侵害の検査で、中継の先のファイアウォールが、中継に接続した発信元だけを見て、中継自身を見ないか。`keepsSource: true` と両方を `true` にすると `InvalidClause`。[侵害耐性](#侵害耐性) | `false` |
| `sendersAll` | `true` または `false` | `deliversTo` を持つ `Component` (チャネル) だけ。`true` なら、誰でもチャネルにメッセージを入れられる。`senders` と両方を書く (`true` のとき) と `InvalidClause`。`false` だけを書くと、誰も入れられない。[侵害耐性](#侵害耐性) | `senders` も書かないと誰でも入れられるとみなし、警告 `UnrestrictedChannel` |
| `allowsAll` | `true` または `false` | `Firewall` だけ。`true` なら、すべての発信元 (`0.0.0.0/0`) を許す。`allows` と両方を書くと `InvalidClause` | `false` |
| `terraform` | 文字列 | `Network`、`Link`、`Component`、`Role`、`Firewall` だけ。この宣言が写す Terraform のリソースのアドレス (`aws_subnet.private["a"]`)。`infracle drift` だけが読み、計算は読まない。同じアドレスを 2 つの宣言に書くと、2 つ目が `InvalidClause`。[terraform.md](./terraform.md) | なし |
| `in`、`fulfils`、`requires`、`backsUp`、`attaches`、`guardedBy`、`forwardsTo`、`deliversTo`、`senders`、`allows`、`partOf`、`between`、`from`、`to`、`fails`、`destroys`、`corrupts` | 名前、または名前の並び | [関係の項目](#関係の項目) | なし |

値の型は次のとおりです。

- 百分率は `99.95` のような数値で、0 以上 100 以下です。百分率の文字列は、浮動小数点を経由せず有理数へ直接変換します。
- 時間は `45m` のように、数値の直後に単位を続けて書きます。単位は `s` (秒)、`m` (分)、`h` (時間)、`d` (日) で、`1.5h` のような小数も書けます。引用符は付けません。引用符で囲んだ時間は、ほかの型に合わない値と同じく `InvalidClause` です。
- 文字列は `"vm"` のように引用符で囲みます。`type`、`scope`、`mode`、`replication` の値は、語ではなく文字列で書きます。引用符のない語は `InvalidClause` です。
- 真偽は `true` と `false` です。`fencing`、`compromisable`、`keepsSource`、`passthrough`、`sendersAll`、`allowsAll` が読みます。
- 経路表は `{ 宛先: ホップ, ... }` の形の、項目と値の並びです。`routes` だけが読みます。キーは名前で、値は名前か、`[A, B]` の形の名前の並びです。ほかの項目に書くと `InvalidClause` です。

型に合わない値は `InvalidClause` です。`interface` の制約に反する値は `ConstraintViolation` です。

### 稼働確率の決まり方

基本事象の稼働確率は基底ごとに決まります。

- `estimate` 基底では、`estimate` があればそれを使います。なければ `mtbf` と `mttr` が両方あるときに `mtbf / (mtbf + mttr)` を使います。どちらもなければ、確率はありません。
- `sla` 基底では、`sla` だけを使います。`domain` は `sla` を持てないので、`sla` 基底で構造関数に残った `domain` は確率を持ちません。

`Network` は、`sla`、`estimate`、`mtbf`、`mttr` のどれかがあるときだけ基本事象になります。`maxRepair` だけでは基本事象になりません。数値を 1 つも持たないネットワークは、自分だけで止まることがなく、置かれたドメインと親とともに止まります。`Link` は、数値の有無によらず基本事象で、数値がなければコンポーネントと同じく `not decided` です。

確率のない基本事象が稼働率の台にあるとき、その稼働率は `not decided` です。1.0 とみなしません。

## `interface`

<!-- derived-from ./presets.md#言語への追加 -->

`interface` は型を作ります。型は、同じ値と制約を持つ宣言が共有する定義です。

```text
interface SmallVm extends Component {
  label = "社内標準の VM"
  type = "vm"
  sla = 99.5
  mtbf = 720h
  mttr = 45m
  source = "社内運用記録 2026 上期"
  asOf = "2026-07-01"
}

interface Rdbms extends Component {
  type: "rdbms"
  in: Zone
  mtbf: Duration
}

const Db1: Rdbms = { label: "DB (1a)", mtbf: 2000h, in: Az1 }
```

- `extends` は 1 つだけです。組み込みの型か、別の `interface` を書きます。`extends` がなければ `Syntax`、名前がなければ `UnknownReference`、循環は `ExtendsCycle` です。
- 項目の書き方は 2 通りです。`name = value` は既定値で、宣言で上書きできます。`name: constraint` は制約で、宣言の値が満たすべき条件です。1 つの項目に両方は書けず、書くと `InvalidClause` です。
- 制約は 4 種類です。

| 制約 | 例 | 意味 |
|---|---|---|
| リテラル | `type: "rdbms"` | 値がこれと等しい。宣言が書かなければ、この値になる |
| 和 | `mode: "failover" \| "quorum"` | どれかと等しい |
| 型の名前 | `in: Zone` | 関係の項目の参照先の型が、その型か、それを extends した型 |
| 必須 | `mtbf: Duration` | 宣言が書かなければ `MissingField`。型は `Duration`、`number`、`string`、`boolean` |

- 宣言の値が制約に反すると `ConstraintViolation` です。参照先の型が違うと `TypeMismatch` です。診断は値の位置で 1 つ出ます。反した値は読まれないので、続けて別の診断は出ません。
- 子の `interface` は、親の既定値を上書きできます。制約は狭められますが、緩められません。親の制約に反する既定値や制約は `ConstraintViolation` です。既定値は、その型の制約にも従わなければなりません。
- 宣言の値は、型の既定値と制約のリテラルの上に、宣言自身の値を重ねたものです。両方にある項目は宣言の値を使います。
- 型から受け継いだ値の誤りは、型の注釈の位置で報告し、メッセージに `(inherited from `X`)` を付けます。
- `label`、`source`、`asOf` は注記です。`infracle presets` が表示し、宣言には受け継がれません。`source` は文字列、`asOf` は `"2026-12-03"` の形の日付の文字列です。誤りは `InvalidClause` です。
- 関係の項目 (`in` など) は、制約 (`in: Zone`) だけを書けます。既定値にすると `InvalidClause` です。
- 型にない項目は `UnknownClause` です。
- どの宣言からも使われず、どの `interface` からも extends されない `interface` は、`UnusedInterface` の警告です。
- `interface` の Id は、他の宣言と同じ名前空間にあります。重なると `DuplicateDeclaration` です。組み込みの型や `import` した型と重なると `NameOverlap` です。
- 型の誤りで作れなかった宣言は、ノードになりません。その名前を参照しても、続けて別の診断は出ません。
- 型はノードではありません。基本事象にならず、構造関数にも、`OrphanComponent` などの診断にも現れません。検査の引数にもできません。

### `import` と組み込みモジュール

`import { Ec2Instance, RdsMultiAz } from "aws"` は、組み込みモジュール `aws` の型を、名前で取り込みます。`aws.Ec2Instance` の形はありません。

- 組み込みモジュールは `aws`、`gcp`、`cloudflare` です。ほかの名前は `UnknownModule` で、位置はモジュールの文字列です。
- モジュールにない型の名前は `UnknownReference` です。取り込めなかった名前を使う宣言は、続けて診断を出しません。
- 取り込んだ名前が、別の型や宣言、別の `import` と重なると `NameOverlap` です。
- `import` の有無はモデル全体で数えます。ディレクトリのどれか 1 つのファイルが `import` すれば、すべてのファイルが参照できます。
- `import` していない型の名前は `UnknownReference` です。
- `import` のないモデルは、組み込みモジュールを読みません。
- 組み込みモジュールが持てるのは `module` と `export interface` だけです。診断のパスは `<builtin>/<module>.infra` です。
- 組み込みの型の一覧は [`infracle presets`](./cli-reference.md#presets) が出します。値の方針は [presets.md](./presets.md) にあります。

### ライブラリ

<!-- derived-from ./import.md#ライブラリとモデルのメンバー -->

`from` の文字列が `./` か `../` で始まると、利用者のファイルを指します。`import { AppVm } from "./lib/app.infra"` のように、`import` を書いたファイルのあるディレクトリからの相対パスで、拡張子 `.infra` まで書きます。それ以外の文字列は組み込みモジュールの名前です。設計は [import.md](./import.md) にあります。

- パスは文字列のまま結合して `.` と `..` を畳みます。シンボリックリンクの後ろの `..` は、リンクを置いたディレクトリへ戻ります。診断に出すパスも、渡したパスから同じ規則で作ります。絶対パス (`/` で始まる文字列) は `UnknownModule` です。
- 読むときはシンボリックリンクをたどり、リンクをたどった実際のパスで同じファイルかを決めます。別のパスで同じファイルに着けば同じライブラリで、リンクを通って同じファイルに戻る `import` や `extends` は `ImportCycle` です。
- `export interface` を 1 つでも持つファイルが**ライブラリ**です。ファイルの中身だけで決まり、`import` されているかには依りません。ライブラリが持てるのは `module`、`import`、`export interface` だけで、`const`、`export` のない `interface`、検査の呼び出しは `UnknownKind` です。
- ディレクトリを渡すと、その下の `.infra` ファイルのうちライブラリでないものがモデルのメンバーです。ライブラリはメンバーにならず、`import` されたときにだけ読みます。`import` されないライブラリは、構文の誤りだけを報告します。`export` のないファイル (`types.infra` など) は今までどおりメンバーで、`import` なしで参照できます。このファイルを `import` すると `UnknownModule` です。
- 取り込めるのは、ライブラリが `export interface` で宣言した名前だけです。ない名前は `UnknownReference` です。ライブラリの中の `import` はそのライブラリの中だけで効き、取り込む側には入りません (再エクスポートはしません)。
- 型の同一性は、ライブラリの正規化したパスと名前の組です。同じライブラリを 2 つの経路で `import` しても 1 回だけ読み、同じ型になります。違うライブラリ (または組み込みモジュール) の同じ名前を 1 つのモデルに取り込むと `NameOverlap` です。
- `import` がたどる先が自分に戻ると `ImportCycle` で、位置は閉路を閉じた `import` の文字列です。ファイルがない、読めない、ライブラリでない、のどれも `UnknownModule` で、メッセージで理由を分けます。
- `import` の効く範囲は、組み込みモジュールと同じくモデル全体です。ライブラリそのものを渡すと、そのライブラリを解決して診断を出します。メンバーがないので、分析するものはサービスのないモデルと同じです。

### `extends`、`override`、`delete`

<!-- derived-from ./variants.md#書き方 -->
<!-- constrained-by ./variants.md#誤り -->

`extends "./base.infra"` は、このファイルを、そのパスのモデルの変種にします。もとのモデルの宣言と検査をすべて受け継ぎ、変種に書いた `override` と `delete` を当て、変種の `const` と検査を足した全体を 1 つのモデルとして解決します。設計は [variants.md](./variants.md) にあります。

```text
module shop.checkout_fixed
extends "../checkout/checkout.infra"

override const NatA: Component = { label: "NAT gateway (1a)", type: "nat", in: Az1, fulfils: EgressA }
const EgressA: Role = { label: "外向き通信 (1a)", needs: 1 }

delete Egress
delete meetsRto(Checkout, LoseApps)
```

- `extends` は 1 つのファイルに 1 つで、`module` と `import` のあと、最初の宣言より前に書きます。2 つ書いたり、宣言のあとに書いたりすると構文の誤り (`Syntax`) です。パスの規則は利用者モジュールの `import` と同じで、`./` か `../` で始まり、`.infra` まで書きます。もとがさらに `extends` を持てば、連鎖をたどります。
- `override const X: T = { ... }` は、もとのモデルの宣言 `X` を置き換えます。項目は混ぜず、書いた本体が新しい本体のすべてです。型 `T` はもとと違ってもかまいません。置き換えた宣言は、もとの位置に残ります。
- `delete X` は、もとのモデルの宣言 `X` (`Property` を含む `const`) を取り除きます。`delete <検査>` は、もとのモデルの検査の呼び出しを、空白とコメントを除いた字句の一致で取り除き、同じ検査が 2 つ以上あればすべて取り除きます。
- そのほかの `const` と検査は、もとのモデルのあとに足されます。もとのモデルの `module`、`import`、`interface` も受け継ぎます。
- `override` と `delete` は、文の先頭でだけ予約語です。項目名は `delete` でもかまいません。
- 変種もとのモデルも、ファイル 1 つのモデルです。`MODEL` のあるディレクトリのメンバーが `extends` を書くと `InvalidClause` です。

| 誤り | 診断 | 位置 |
|---|---|---|
| `override` か `delete` の名前、`delete` の検査が、もとのモデルにない。`extends` のないファイルに `override` か `delete` がある。`interface` の名前を指す | `NotInBase` | `override` か `delete` の対象 |
| 同じ名前や同じ検査に、`override` か `delete` を 2 回書いた | `InvalidClause` | 2 回目 |
| `override` を付けずに、もとのモデルと同じ名前を宣言した (`delete X` のあとの `const X` を含む) | `DuplicateDeclaration` | 変種の名前 |
| 取り除いた名前を、残った宣言か検査がまだ参照している | `DeletedInUse` (参照している側の場所と名前をすべて挙げる) | `delete` の名前 |
| もとのファイルがない、読めない、ライブラリである | `UnknownModule` | `extends` の文字列 |
| `extends` をたどると自分に戻る | `ImportCycle` | 閉路を閉じた `extends` の文字列 |

## 関係の項目

関係は、主語になる宣言の項目で書きます。値は名前 1 つか、`[A, B]` の形の名前の並びです。

| 項目 | 付く型 | 値 | 意味 |
|---|---|---|---|
| `in` | `Domain` (`Region`、`Zone` を含む) | ドメインの並び | 並びのドメインに含まれる。複数書くと、すべてが稼働していることが要る |
| `in` | `Component` | ドメインの並び | コンポーネントはドメインに置かれる。複数書くと、すべてが稼働していることが要る |
| `fulfils` | `Component` | ロールの並び。名前を `primary(...)` で包める | コンポーネントはロールのメンバー |
| `requires` | `Component`、`Role`、`Service` | ロールか接続の並び。名前を `soft(...)` で包める。`soft(X, 1h)` のように猶予を付けられる | 主語は並びのロールと接続が稼働しないと稼働しない。接続も `soft(...)` で包める |
| `in` | `Network`、`Link` | ドメインの並び | 置かれたドメイン。`Component` の `in` と同じ |
| `partOf` | `Network` | ネットワーク 1 つ | 親のネットワーク。親が止まると止まる。親を共有するネットワークどうしは、ローカル経路で届く。循環すると `PartOfCycle` |
| `attaches` | `Component` | ネットワークの並び | コンポーネントがそのネットワークで送り、受ける。接続の端点と、経路のホップになるコンポーネントに要る |
| `guardedBy` | `Component` | ファイアウォールの並び | この部品への接続を受け入れる規則。どれか 1 つが許せば許す。ないか空の並びなら、誰からでも接続できる。[侵害耐性](#侵害耐性) |
| `forwardsTo` | `Component` | ロールの並び | この部品は受けた要求を、ロールのメンバーに自分の名で中継する (ロードバランサー、リバースプロキシ)。経路のホップにもなると `InvalidClause`。[侵害耐性](#侵害耐性) |
| `deliversTo` | `Component` | ロールの並び | この部品はチャネル (キュー、トピック) で、入ったメッセージをロールのメンバーに配る。受け手の経路とファイアウォールは読まない。`senders`、`sendersAll` が付く。`forwardsTo` か `guardedBy` と両方書くと `InvalidClause`。[侵害耐性](#侵害耐性) |
| `senders` | `Component` | コンポーネントかロールの並び | チャネルにメッセージを入れてよい部品。ロールなら、そのメンバー。`deliversTo` のない部品に書くと `InvalidClause`。`sendersAll: true` と両方書くと `InvalidClause`。[侵害耐性](#侵害耐性) |
| `allows` | `Firewall` | ファイアウォール、コンポーネント、ネットワークの並び | 接続を許す発信元。ファイアウォールならそれが守る部品、ネットワークならそこかその子孫にいるもの。[侵害耐性](#侵害耐性) |
| `between` | `Link` | ネットワークちょうど 2 つの並び | 回線の両端。向きはない。必須。2 つでなければ `InvalidClause`、なければ `MissingField` |
| `from`、`to` | `Flow` | コンポーネントかネットワーク 1 つ | 接続の始点と終点。どちらも必須で、なければ `MissingField` |
| `backsUp` | `Component` | ロールの並び | コンポーネントがロールのバックアップを保存する。コンポーネントに `backupInterval`、ロールに `replication` が要る。ロールに `replication` がなければ `InvalidClause`。ロールのメンバーではないので、`OrphanComponent` にならない |
| `fails` | `Scenario` | ドメイン、コンポーネント、ネットワーク、回線の並び | シナリオで故障する基本事象。数値を持たないネットワークは基本事象ではないので、`VacuousScenario` の警告を出し、止めない。置かれたドメインを書く |
| `destroys` | `Scenario` | ドメイン、コンポーネント、ネットワーク、回線の並び | シナリオでデータが失われる基本事象。止まることも含むので、`fails` と同じ事象を止める。ドメインなら、`in` をたどって置かれたすべてのコンポーネントのデータが失われる |
| `corrupts` | `Scenario` | ロールの並び | シナリオで、ロールのデータが論理的に壊れる。バックアップからしか戻せない。ロールに `replication` が要り、なければ `InvalidClause`。シナリオに `maxDetection` が要る。計算は [corruption.md](./corruption.md) |

```text
const Db1: Component = { label: "RDS primary (1a)", type: "rdbms", in: Az1,
  fulfils: primary(Database) }
const AppTier: Role = { label: "注文 API", requires: [Database, soft(Session)] }
const Checkout: Service = { label: "注文確定", requires: [Resolve, Ingress, AppTier, Database, Payment] }
const LoseAz1: Scenario = { label: "1a 全断", fails: [Az1] }
```

- 名前は関数の形の語で包めます。`fulfils: primary(Database)` はそのコンポーネントを `Database` の現用系にし、`requires: [Database, soft(Session)]` は依存が止まっても主語が止まらず縮退するようにします。包める語は、`fulfils` では `primary`、`requires` では `soft` だけです。ほかの語は `InvalidClause` です。
- `soft(X, 1h)` は、`X` が止まると主語を縮退させ、`X` が 1h より長く止まったままなら主語を止めます。止まった長さは各事象の `maxRepair` で決め、`maxRepair` のない事象は戻らないとみなします。猶予は 0 より大きい時間 1 つで、ほかの形と、`primary` に付けた猶予は `InvalidClause` です。意味と検査ごとの読み方は [delayed.md](./delayed.md) です。`requires` は、ロールのほかに接続 (`Flow`) も書けます。`soft(...)` で包んでもかまいません。
- 並び `[A, B]` を書けるのは関係の項目だけです。値の項目に並びを書くと `InvalidClause` です。関係の項目に文字列や数値を書いても `InvalidClause` です。
- 同じ項目を 2 回書くと `InvalidClause` です。並びにまとめます。同じ並びに同じ名前を 2 回書くと、2 つ目の名前の位置で `InvalidClause` です。項目と項目のあいだの `,` を忘れると `Syntax` です。
- 並びの名前は、ほかの宣言と同じく、前方参照も別ファイルへの参照もできます。名前がなければ `UnknownReference`、ノードの種類が違えば `WrongKind` で、どちらも並びのその名前の位置で報告します。型の名前を指定する制約 (`in: Zone`) があるときは、参照先の型が合わなければ `TypeMismatch` で、これも並びのその名前の位置で報告します。
- 項目がその型に許されなければ `UnknownClause` です。
- ロールのメンバーの順序は、`fulfils` を書いたコンポーネントの宣言の順序です。`backsUp` のコンポーネントの順序も同じです。複数のファイルにまたがるときは、ファイルのパスの順、ファイル内の宣言の順です。
- `primary` を付けたメンバーは、`mode: "failover"` のロールに 1 つ要ります。`PrimaryMissing` と `PrimaryAmbiguous` の規則は、これまでと同じです。

## ネットワークと接続

<!-- constrained-by ./network.md#言語への追加 -->
<!-- constrained-by ./network.md#経路の選び方 -->

`Network`、`Link`、`Flow` で、どこからどこへ通信が届くかを書きます。接続 (`Flow`) の稼働率は、経路表から求めた道ごとの稼働の OR です。設計の理由と計算は [network.md](./network.md) にあります。

```text
const Vpc: Network = { label: "shop VPC", in: Tokyo }
const PrivateA: Network = { label: "private (1a)", in: Az1, partOf: Vpc,
  routes: { default: NatA, OnPrem: [Dx1, Dx2] } }
const Dx1: Link = { label: "専用線 1", mtbf: 4380h, mttr: 4h, in: TY2, between: [PrivateA, OnPrem] }
const NatA: Component = { label: "NAT (1a)", mtbf: 4000h, mttr: 30m, in: Az1, attaches: [PublicA] }
const PayA: Flow = { label: "app (1a) → 決済", from: App1, to: PayGw }
const App1: Component = { label: "app (1a)", in: Az1, attaches: [PrivateA], requires: [PayA] }
```

- 経路表 `routes` のキーは、宛先のネットワークの名前か `default` です。値は、ホップ 1 つか、`[A, B]` の形のホップの並びです。ホップはコンポーネントか回線です。どれか 1 つのホップで届けば届きます。
- 経路の選び方は、[network.md](./network.md#経路の選び方) のとおりです。宛先のネットワークの祖先か自身をキーに持つ項目と、共通の祖先を通るローカル経路のうち、`partOf` の木で最も深いものを選びます。`default` の深さは 0 です。
- 接続の端点がコンポーネントなら、その `attaches` のネットワークが始点と終点です。ネットワークなら、それ自身です。端点のコンポーネント自身の稼働は、接続に含めません。
- 道は、ネットワークを重複せずにたどる単純道です。接続ごとに、モデルを読み込むときに 1 度だけ求めます。1 つの接続の道は 1024 本までです。
- 経路のホップになったコンポーネントと、接続の端点のコンポーネントは、ロールのメンバーでなくても `OrphanComponent` になりません。
- `infracle paths` が、接続ごとの道を出します。[`paths`](./cli-reference.md#paths) に書きます。

## 侵害耐性

<!-- constrained-by ./compromise.md#言語への追加 -->
<!-- constrained-by ./compromise.md#接続できる条件 -->
<!-- constrained-by ./compromise.md#言語と-s1-への追加 -->
<!-- constrained-by ./compromise.md#言語と-s1-への追加-s2b -->
<!-- constrained-by ./compromise.md#s3-の言語への追加 -->

`Firewall`、`guardedBy`、`forwardsTo`、`keepsSource`、`passthrough`、`deliversTo`、`senders`、`sendersAll`、`compromisable` と検査 `resistsCompromise` で、攻撃者がいくつの部品を乗っ取れば標的に接続できるかを書きます。設計の理由と計算は [compromise.md](./compromise.md) にあります。

```text
const AlbSg: Firewall = { label: "alb", allowsAll: true }
const AppSg: Firewall = { label: "app", allows: [AlbSg] }
const Alb: Component = { label: "ALB", type: "lb", in: Tokyo, attaches: [PublicA, PublicC],
  guardedBy: [AlbSg], forwardsTo: [AppRole] }
const AppA: Component = { label: "app (1a)", type: "vm", in: Az1, attaches: [PrivateA],
  guardedBy: [AppSg], fulfils: [AppRole] }
resistsCompromise(Orders, 1)
resistsCompromise(Orders, 1).from(CorpLan)
```

- 足場 (攻撃者の起点のネットワーク、乗っ取った部品、通った中継) から部品に接続できるのは、足場のネットワークから部品の `attaches` のどれかへ[経路](#ネットワークと接続)で届き、部品に `guardedBy` がないか、そのどれかが足場を許すときです。故障は考えません。
- ファイアウォールが発信元を許すのは、`allowsAll: true` のとき、`allows` に発信元自身、発信元の `guardedBy` のファイアウォール (自分自身を書けば、自分が守る部品どうし)、発信元が付くネットワーク (起点ならそのネットワーク) かその祖先があるときです。`allows` も `allowsAll` もないファイアウォールは何も許しません。
- 乗っ取れる部品 (コンピュート: `type` が `"vm"`、`"container"`、`"function"` のもの。`compromisable` を書けばそれに従う) は、接続できれば 1 回の侵害で乗っ取れます。ほかの部品は乗っ取らず、標的と中継にだけなります。中継 (`forwardsTo`) には、乗っ取らずに、その名で `forwardsTo` のメンバーへ要求を送れます。
- `keepsSource: true` の中継 (クライアントの IP を保つ Network Load Balancer) の先では、ファイアウォールは中継自身か、中継に接続した発信元 (それがまた発信元を保つ中継なら、それが持ってきた発信元も) のどれかを許せば接続を許します。`forwardsTo` のない部品に `keepsSource` を書くと、値が `true` でも `false` でも `InvalidClause` です。
- `passthrough: true` の中継 (GCP のパススルーの Network Load Balancer) は、発信元を `keepsSource` と同じく運びますが、中継自身は発信元になりません。先のファイアウォールは、中継に接続した発信元 (と、それが持ってきた発信元) のどれかを許すときだけ接続を許します。`forwardsTo` のない部品に `passthrough` を書くと、値が `true` でも `false` でも `InvalidClause` です。`keepsSource: true` と `passthrough: true` の両方を書いても `InvalidClause` です ([compromise.md](./compromise.md#言語と-s1-への追加-s2b))。
- チャネル (`deliversTo` を持つ部品) には接続せず、権限で入ります。起点からは `sendersAll: true` (か `senders` も `sendersAll` も書かない) のときだけ、乗っ取った部品からは、それに加えて `senders` に名があるか `senders` のロールのメンバーのときに、メッセージを入れられます。中継は入れません。入ったメッセージは、`deliversTo` のメンバーのすべてに届きます。受け手が乗っ取れる部品なら 1 回の侵害で乗っ取れ、チャネルなら先にも配られ、それ以外は標的にだけなります。受け手の経路とファイアウォールは読みません。標的のチャネルは、メッセージを入れられれば届きます。チャネルは接続の標的にならず、`Unguarded` と `Untyped` の対象にもなりません。[compromise.md](./compromise.md#s3-の言語への追加)
- `guardedBy` か `forwardsTo` を持つ部品、チャネル、`senders` に名指しされた部品、`resistsCompromise` の標的の部品、ファイアウォールの `allows` に名指しされた部品は、ロールのメンバーでなくても `OrphanComponent` になりません。
- 標的 (ロールならメンバーすべて) が `attaches` を持たない検査は、`not decided` (`the target attaches to no network`) です。そうでなく、起点から経路でどの部品にも届かない (ファイアウォールは見ない) 検査は、`not decided` (`the origin reaches no component`) です。
- `infracle compromise` が、検査ごとの最小侵害集合と判定を出します。[`compromise`](./cli-reference.md#compromise) に書きます。

## 検査

検査は `name(A, B)` の形の関数呼び出しで、チェーンメソッド `.method(...)` を後ろに付けられます。アサーションだけが検査です。引数は宣言済みの識別子です。引数の数が違うと `BadArity`、宣言のない名前は `UnknownReference`、ノードの種類の合わない名前は `WrongKind` です。

| 検査 | シグネチャ | 意味 |
|---|---|---|
| `survives` | `(Service か Flow, Scenario)` | シナリオの下でサービスか接続が稼働する、というアサーション |
| `tolerates` | `(Service か Flow, n)` | 任意の n 個以下の基本事象の故障でサービスか接続が稼働する、というアサーション |
| `meetsRto` | `(Service, Scenario)` | シナリオの事象が時刻 0 に同時に壊れたあと、サービスが `rto` 以内に戻る、というアサーション。サービスに `rto` がなければ `InvalidClause` |
| `meetsRpo` | `(Service, Scenario)` | シナリオで失うデータの時間幅が `rpo` 以内、というアサーション。サービスに `rpo` がなければ `InvalidClause`。サービスが hard 依存でたどれる `replication` 付きのロールがなければ `not decided` (`NoDataRole`)。計算は [rpo.md](./rpo.md) |
| `resistsCompromise` | `(Component か Role, n)` | 攻撃者が n 個以下の部品を乗っ取っても標的に接続できない、というアサーション。ロールならメンバーのどれかに接続できれば届く。`n` は 0 以上の整数。`compromise` と `verify` が判定する。計算は [compromise.md](./compromise.md#計算) |

名前のない述語は `UnknownPredicate` で、メッセージが使える検査の名前を示します。関係の述語だった `within`、`placed`、`fulfils`、`requires`、`fails`、`destroys`、`corrupts`、`backsUp` を述語の形で書いても同じです。関係は宣言の項目に書きます。

### チェーンメソッド

| メソッド | 付く検査 | 意味 |
|---|---|---|
| `.over("level")` | `tolerates` | `level` を持つドメインの故障だけを数える |
| `.fullyUp()` | `survives`、`tolerates` | 稼働するだけでなく、レベルが `up` であることを求める。引数はない。2 回書くと `InvalidClause`。[`up` を求める検査](#up-を求める検査)を見る |
| `.from(N)` | `resistsCompromise` | 攻撃者がいるネットワーク。省くと `Internet` という名前のネットワーク。それがなければ `NoAttackerOrigin`。2 回書くと `InvalidClause` |

検査にないメソッドは `UnknownMethod` で、`.fullyUp()` を `meetsRto`、`meetsRpo`、`resistsCompromise` に付けた場合も同じです。`.fullyUp(x)` のように引数を渡すと `BadArity` です。`.over("level")` の `level` は文字列で、その階層を持つドメインがなければ `UnknownReference` です。引用符のない語は `InvalidClause` です。

## 稼働の条件

<!-- constrained-by ./corruption.md#他の検査が読むもの -->

構造関数は、故障した基本事象の集合から各ノードの稼働を決めます。

| ノード | 稼働する条件 |
|---|---|
| `domain` | 自身が故障しておらず、`in` の親がすべて稼働している |
| `component` | 自身が故障しておらず、`in` のドメインがすべて稼働し、`requires` する hard 依存のロールがすべて稼働している |
| `role` | メンバーのうち `needs` 個以上が稼働し、`requires` する hard 依存のロールがすべて稼働している。`replicas: R` のロールは、止まった単位 (メンバー、`spreadOver` があればその階層のドメインごとのメンバーの組) が `R - needs` 個以下 |
| `service` | `requires` する hard 依存のロールと接続がすべて稼働している |
| `network` | 自身の基本事象 (あれば) が故障しておらず、`in` のドメインがすべて稼働し、`partOf` の親が稼働している |
| `link` | 自身が故障しておらず、`in` のドメインがすべて稼働している |
| `flow` | 道のどれかが稼働している。道は、通るすべてのネットワーク、ローカル経路で通った共通の祖先、すべてのホップが稼働していること。端点のコンポーネントは含まない |

コンポーネントとロールの `requires` が接続を含むときも、hard 依存の接続がすべて稼働していることが要ります。接続の稼働は回路のゲートで、道ごとの稼働率を掛け合わせず、同じ基本事象を共有する道を 1 度だけ数えます。計算は [network.md](./network.md#経路が稼働する条件) です。

`sla` 基底では、`sla` を持つコンポーネント、ネットワーク、回線とロールが 1 つの基本事象になります。コンポーネント、ネットワーク、回線は `in` の配置が、ロールはメンバーが構造関数から外れます。ネットワークの `partOf` の親は外れません。`requires` の先は外れません。契約の下限を独立に組み合わせた値なので、契約をまたぐゾーンの共有は見えません。畳まれたロールのメンバーは回路にないので、そのロールの `degradedBelow` は読まれません (`DegradedBelowUnderSla`)。`.fullyUp()` の検査がそのロールを読むときは、`not decided` です。

`sla` 基底で、アサーションが故障させる事象がこの畳み込みで隠れているときの判定は、`not decided` で、理由は `VacuousUnderSla` です。隠れた事象とは、サービスの回路にある `sla` ノードが覆う配置先のドメインと、覆うロールのメンバー (とそのメンバーの `requires` 先) です。事象が別の経路で回路に残っていても、契約が覆うノードへの影響は見えないので、隠れたものとして数えます。

- `survives(S, Sc)` は、`Sc` が故障させる事象に隠れたものが 1 つでもあるときに当たります。
- `tolerates(S, n).over("level")` は、`level` を持つドメインに隠れたものが 1 つでもあるときに当たります。
- `.over` のない `tolerates(S, n)` は、隠れた事象が 1 つでもあれば当たります。
- どちらの基底でもサービスの台に入らない事象は、隠れたことになりません。その事象を故障させるシナリオは `VacuousScenario` の対象です。
- `.fullyUp()` のある検査は、soft の辺も読む `Mode::Full` の回路で隠れた事象を数えます。soft の辺だけでたどれるノードが覆う事象も、隠れたものです。`.fullyUp()` のない `tolerates` が決まっていても、同じ検査に `.fullyUp()` を付けると `not decided` になることがあります。
- 隠れた事象があるとき、残った回路が `unmet` を示す場合も `not decided` です。
- `estimate` 基底と性質の検査では起きません。

メッセージは `VacuousUnderSla: Az1 absorbed by App1, NatA` の形で、隠れた事象と、それを覆うノードを名前順に並べます。

`survives` の結果は 3 値です。

| 結果 | 条件 | アサーション |
|---|---|---|
| `up` | soft 依存も hard とみなし、各ロールに `degradedBelow` の台数を求める構造関数が真 | met |
| `degraded` | hard 依存だけで各ロールに `needs` の台数を求める構造関数が真で、`up` ではない。soft 依存が止まっているか、`degradedBelow` のロールの稼働するメンバーが `degradedBelow` 台未満 | met |
| `down` | hard 依存だけで `needs` の台数を求める構造関数が偽 | unmet |

`degradedBelow` のないモデルでは、`up` と `degraded` の差は soft 依存だけです。`degradedBelow` を書いても、`.fullyUp()` のない検査の met と unmet は入れ替わりません。`up` を求めるときは、次の節の `.fullyUp()` を付けます。

シナリオに `corrupts` があると、破損したロールのすべてのメンバーは、気づいた時刻 0 に止まったものとして、`fails` の事象に加えて判定します。`replication: "none"` のスタンバイも止まります。代わりに出せるデータを持たないからです。`meetsRto` も、すべてのメンバーを復元まで待たせるので、2 つの検査は食い違いません。破損は気づくまで動いているように見えますが、気づいて書き込みを止めたあとは、そのメンバーを使えないからです。詳細は [corruption.md](./corruption.md#他の検査が読むもの) です。

`tolerates(S, n)` は、大きさ n 以下の最小カットセットがないときに met です。`.over("level")` を付けると、`level` を持つドメインだけを故障させ、他の基本事象は稼働したままにします。n は `--max-cut` と無関係に、n まで探索します。

### `up` を求める検査

<!-- derived-from ./degraded.md#up-を求める表明 -->

`survives` と `tolerates` は、サービスが稼働していれば met で、`degraded` でも met です。冗長を失ったことを検査で止めるには、チェーンメソッド `.fullyUp()` を付けます。

```text
survives(Api, LoseAz2).fullyUp()
tolerates(Api, 1).fullyUp()
tolerates(Api, 1).over("zone").fullyUp()
```

- `survives(S, Sc).fullyUp()` は、レベルが `up` のときだけ met です。`degraded` と `down` は unmet で、判定の後ろに `[degraded]` か `[down]` を付けます。
- `tolerates(S, n).fullyUp()` は、大きさ n 以下の最小カットセットが、`Mode::Full` の読み方でないときに met です。`Mode::Full` は soft 依存も読み、`degradedBelow` のロールにその台数を求めます。soft 依存の故障も、ロールが余裕を失う故障も、カットセットを作ります。unmet のときは、`.fullyUp()` のない `tolerates` と同じ形で、最小のカットセットを出します。何も故障させなくても `up` にならないモデル (`degradedBelow` がメンバー数を超えるロール) では、空のカットセット `{}` が反例です。
- `.over("level")` と組み合わせられ、順番は問いません。出力は `.over(...)`、`.fullyUp()` の順に書きます。
- `--basis sla` で、検査が読む回路に、`sla` に畳まれて `degradedBelow` を読めないロールがあるときは、`not decided` で、理由は `DegradedBelowUnderSla: Database folded by its sla` の形です。そのロールの `degradedBelow` が `needs` と等しければ、失う余裕がないので当たりません。隠れた事象があるときは、理由は `VacuousUnderSla` が先に出ます。

## 復旧時間

<!-- constrained-by ./rto.md#復旧時刻の計算 -->
<!-- constrained-by ./corruption.md#復旧時刻の計算 -->

`meetsRto(S, Sc)` は、`Sc` の事象が時刻 0 に同時に壊れてから、サービスが戻るまでの時間 `T` を `rto` と比べます。計算と判定の根拠は [rto.md](./rto.md) です。

各ノードの `T` は、依存をたどって決まります。故障していない事象の `T` は 0、故障した事象の `T` は `maxRepair` です。

| ノード | `T` |
|---|---|
| `domain` | 自身、`in` の親のうち最大 |
| `component` | 自身、`in` のドメイン、hard 依存のロールのうち最大 |
| `role` (k-of-n) | メンバーの `T` の k 番目に小さい値と、hard 依存のロールの `T` のうち最大 |
| `role` (`mode: "failover"`) | `min(T(primary), min(T(standby) + switchover))` と、hard 依存のロールの `T` のうち最大 |
| `service` | hard 依存のロールと接続の `T` のうち最大 |
| `network` | 自身 (基本事象があるとき)、`in` のドメイン、`partOf` の親のうち最大 |
| `link` | 自身、`in` のドメインのうち最大 |
| `flow` | 道ごとの `T` のうち最小。道の `T` は、道の要素 (通るネットワーク、ローカル経路の共通の祖先、ホップ) の `T` の最大 |

- soft 依存は数えません。縮退して動いていれば、戻ったとみなします。猶予のある依存 `soft(X, g)` は、`T(X) > g` のときだけ `T(X)` を数えます ([delayed.md](./delayed.md#検査))。
- `replication` を持つロールのデータを持つメンバーがすべて `destroys` で失われると、そのロールのメンバーの `T` は、`max(T, 復元の時刻)` になります。復元の時刻は、失われていないバックアップ `B` の `T(B) + maxRestore(B)` のうち最小で、バックアップがなければ戻りません。データが残るメンバーが 1 つでもあれば、変わりません。詳細は [rto.md](./rto.md#データを失ったあとの復旧) です。
- シナリオが `corrupts` するロールのメンバーの `T` も、`max(T, 復元の時刻)` になります。データが残るメンバーがあっても同じです。破損は複製を通ってすべてのメンバーに伝わるからです。復元の時刻の最小を取るバックアップは、使えるものだけです。使えるとは、`destroys` で失われておらず、`retention >= backupInterval + maxDetection` を満たすことです。時刻 0 は破損に気づいた時刻なので、気づくまでの時間は復旧時間に入りません。使えるバックアップがなければ戻りません。詳細は [corruption.md](./corruption.md#復旧時刻の計算) です。
- 構造は `estimate` 基底のものを読みます。`--basis` に関係せず、`VacuousUnderSla` も起きません。
- 数は時間の型の有理数で、丸めません。

`maxRepair` のない事象と、`maxRestore` のない復元元のバックアップは、2 通りに数えます。

- `T_bound`: 戻らないとみなす。
- `T_free`: 時刻 0 に戻るとみなす。

| 条件 | 判定 |
|---|---|
| `T_bound <= rto` | met |
| `T_free > rto` | unmet |
| それ以外 | `not decided`。理由は `RepairUnbounded` で、判定が修理を待つ事象を名前順に出す |

判定が修理を待つ事象とは、ほかの `maxRepair` のない事象の戻る側と戻らない側の分け方をうまく選ぶと、その事象を戻らない側から戻る側へ動かすだけで、`T > rto` が `T <= rto` に変わる事象です。分け方を試すのは 12 個までです。それを超えるときは、`maxRepair` のない故障事象と `maxRestore` のないバックアップをすべて出します。

## 性質

<!-- constrained-by ./temporal.md#遷移系 -->
<!-- constrained-by ./temporal.md#言語への追加 -->

性質は、障害、修理、フェイルオーバーの順序に対する問いです。`const <Id>: Property = { label: "...", holds: <形> }` と書きます。`holds` は必須で、なければ `MissingField` です。形とチェーンは複数行にまたがれます。

```text
const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ", holds: singleActive(Database) }

const CheckoutSelfHeals: Property = { label: "1 ゾーンの障害は修理なしで戻る",
  holds: recovers(Checkout).over("zone").faults(1) }

const ZonesStand: Property = { label: "1 回の障害で両方のゾーンは落ちない", holds: always(up(Az1) or up(Az2)) }
```

| 形 | 引数 | 意味 | 種類 |
|---|---|---|---|
| `singleActive(Role)` | `mode: "failover"` のロール | どの到達可能な状態でも、自分が現用系だと信じていて、稼働中のメンバーは 1 つ以下。分断で見えないメンバーも数える | 安全性 |
| `always(expr)` | 条件 | どの到達可能な状態でも `expr` が真 | 安全性 |
| `recovers(Node)` | ドメイン、コンポーネント、ロール、サービス、ネットワーク、回線、接続 | `Node` が停止している状態から、修理なしで、必ず `Node` が稼働する状態に至る | 活性 |

`expr` は `up(Node)`、`down(Node)`、`not`、`and`、`or`、括弧で書きます。`not` が最も強く、次に `and`、最後に `or` の順に結合します。`up(Node)` と `down(Node)` の `Node` は、ドメイン、コンポーネント、ロール、サービス、ネットワーク、回線、接続のいずれかです。

| チェーンメソッド | 付く形 | 意味 | 既定 |
|---|---|---|---|
| `.faults(n)` | すべて | 起きる故障の数を n 以下にする | `--faults` の値 |
| `.over("level")` | すべて | 故障を、その `level` を持つドメインに限る。`.over("partition")` は、監視系からメンバーが見えなくなる事象 `Isolate:m` だけに限る | すべての基本事象と分断事象 |

同じメソッドを 2 度書くと `InvalidClause` です。形にないメソッドは `UnknownMethod` です。`.without(repair)` もこれにあたります。形にない名前は `UnknownPredicate` です。

`recovers` は、フェイルオーバーだけで戻るかを問います。修理は公平とみなしません。故障の数に上限があるので、修理を公平とすると、どのノードもいずれ修理されて戻ります。そのため、ほとんどのモデルで `recovers` が成り立ち、冗長性の有無を見分けられなくなります。修理が起きない振る舞いも反例になります。`.over("level")` の `level` を宣言するドメインがなければ `UnknownReference` です。`singleActive` の引数が `mode: "failover"` でないロールなら `WrongKind` です。

性質の検査は、`--basis` に関係なく `estimate` 基底の構造を読み、soft 依存を数えません。`sla` 基底は契約を持つロールを 1 つの基本事象に畳むので、フェイルオーバーの状態を持てないからです。数値の欠けは性質の判定に影響しません。判定の定義は [temporal.md](./temporal.md) にあります。

## 診断

<!-- constrained-by ./cloudflare.md#100-の-sla-の警告 -->

診断は `path:line:col: severity[Code]: message` の形で出ます。エラーが 1 つでもあると、`avail`、`cuts`、`verify` は数値を計算せず、終了コード 1 で止まります。

| コード | 重さ | 条件 |
|---|---|---|
| `Syntax` | エラー | 字句または構文の誤り。項目と項目のあいだの `,` の欠け、`extends` のない `interface` を含む。次の宣言から読み直し、続きの誤りも報告する |
| `OldForm` | エラー | 古い形。古い宣言の語 (`domain`、`component`、`role`、`service`、`scenario`、`profile`、`property`) で始まる行、`import aws`、`from` 項目、古い検査名 (`meets_rto` など)、snake_case の項目名 (`max_repair` など)、引用符のない階層名 `.over(zone)`。メッセージが新しい形を示す。1 つの誤りに 1 つだけ出す |
| `UnknownKind` | エラー | 組み込みモジュールに `module` と `export interface` 以外の項目がある |
| `UnknownClause` | エラー | 型に許されない項目 |
| `InvalidClause` | エラー | 経路表のキーが、そのネットワーク自身かその祖先 (ローカル経路は上書きできない)、`between` の名前が 2 つでない、同じ名前が `between` の並びか経路表に 2 回ある、経路表の形が誤り、`partOf` に 2 つ以上、`default` という名前のネットワーク、同じ `terraform` のアドレスを 2 つ目の宣言に書いた、項目の値が型に合わない、`asOf` が日付でない、既定値と制約の両方を持つ項目、関係の項目の既定値、宣言に書いた `level`、`export` を組み込みモジュールの外で使った `interface`、`override` か `delete` の重複、`MODEL` のあるディレクトリのメンバーの `extends`、項目が重複している、`mode: "failover"` でないロールの `fencing`、`partition` というレベル名、`rto` のないサービスへの `meetsRto`、`rpo` のないサービスへの `meetsRpo`、`mode: "failover"` でも単一メンバーでもないロールの `replication`、単一メンバーのロールの `none` 以外の `replication`、`replication: "async"` でないロールの `maxLag`、`replication` のないロールへの `backsUp` または `corrupts`、`corrupts` のないシナリオの `maxDetection`、関係の項目の並びの中の重複、引用符で囲んだ時間、引用符のない語の文字列、`allowsAll: true` と `allows` の両方を書いたファイアウォール、経路のホップになった `forwardsTo` を持つ部品 (位置はそのホップ)、`.from` を 2 回書いた `resistsCompromise`、`forwardsTo` のない部品の `keepsSource` か `passthrough`、`keepsSource: true` と `passthrough: true` の両方を書いた部品 |
| `UnknownPredicate` | エラー | 検査または性質の形の名前がない。項目になった関係の述語 (`within`、`placed`、`fulfils` など) を含む。メッセージが使える名前を示す |
| `UnknownMethod` | エラー | 検査にないチェーンメソッド |
| `UnknownReference` | エラー | 宣言のない名前 (関係の項目の並びの名前を含む)、型の名前がない型注釈と `extends`、その階層を持つドメインがない `.over("level")`、モジュールにない `import` の名前 |
| `UnknownModule` | エラー | `import` が組み込みモジュールにない名前を指す、またはライブラリのパスが絶対パス、読めない、ライブラリでない。位置はモジュールの文字列。`extends` のもとのファイルがない、読めない、ライブラリである、パスでないときも出し、位置は `extends` の文字列 |
| `ImportCycle` | エラー | ライブラリの `import` が、たどると自分に戻る。位置は閉路を閉じた `import` の文字列。`extends` がたどると自分に戻るときも出し、位置は閉路を閉じた `extends` の文字列 |
| `NotInBase` | エラー | `override` か `delete` が、もとのモデルにない名前か検査を指す。`extends` のないファイルの `override` か `delete`。位置は `override` か `delete` の対象 |
| `DeletedInUse` | エラー | `delete` で取り除いた名前を、残った宣言か検査がまだ参照している。参照している側の場所と名前をすべて挙げる。位置は `delete` の名前。名前ごとに 1 つ |
| `NameOverlap` | エラー | 宣言や `interface` の名前が組み込みの型の名前と同じ、`import` した名前が別の型、宣言、別の `import` と重なる |
| `ConstraintViolation` | エラー | 宣言の値が `interface` の制約に反する、`interface` の既定値が制約に反する、子の `interface` が親の制約を緩める。型から受け継いだ値の誤りは、型の注釈の位置に出る |
| `TypeMismatch` | エラー | 関係の項目の参照先の型が、制約 (`in: Zone` など) の型でも、それを extends した型でもない |
| `MissingField` | エラー | 型が必須とする項目 (`label`、`holds`、`mtbf: Duration`、回線の `between`、接続の `from` と `to` など) を書いていない |
| `ExtendsCycle` | エラー | `interface` が `extends` で閉路を作る。`A -> B -> A` と経路を出す。位置は閉路の最初の `interface` |
| `WrongKind` | エラー | 引数、または関係の項目の並びの名前が指すノードの種類が合わない。経路表のキーがネットワークでない、ホップがコンポーネントでも回線でもない、`guardedBy` にファイアウォールでないもの、`forwardsTo` にロールでないもの、`allows` にファイアウォール、部品、ネットワークのどれでもないもの、`deliversTo` にロールでないもの、`senders` に部品でもロールでもないもの、`resistsCompromise` の `n` が整数でない、を含む |
| `NoAttackerOrigin` | エラー | `.from` を省いた `resistsCompromise` があり、`Internet` という名前のネットワークがない。位置はその検査 |
| `BadArity` | エラー | 引数の数が合わない |
| `DuplicateDeclaration` | エラー | 同じ名前を 2 度宣言した。`interface` と `const` の名前の重なりと、ファイルをまたぐ場合も含む。`override` を付けずにもとのモデルの名前を宣言した場合は、メッセージが `override const` と書くよう案内する |
| `RequiresCycle` | エラー | `requires`、メンバー、`in` をたどる依存の閉路。`A -> B -> A` と経路を出す |
| `WithinCycle` | エラー | ドメインの `in` だけの閉路 |
| `Unreachable` | エラー | 接続に道が 1 本もない。メッセージは、経路が尽きたネットワークと宛先を、名前順に挙げる |
| `NotAttached` | エラー | 接続の端点か、経路のホップのコンポーネントに `attaches` がない。コンポーネントごとに 1 回 |
| `LinkNotAttached` | エラー | 経路表のホップの回線が、そのネットワークにもその祖先にも付いていない。位置は経路表のその名前 |
| `PartOfCycle` | エラー | `partOf` が循環する。`A -> B -> A` と経路を出す。位置は宣言の最初のネットワーク |
| `PathLimit` | エラー | 1 つの接続の道が 1024 本を超える。メッセージは本数の下限 (`at least 1025 paths`)。道を探す手数が 2^20 を超えるときも同じコードで、メッセージは手数の上限を示す |
| `RoleUnderfilled` | エラー | `needs` がメンバー数を超えるロール。`replicas` のあるロールでは、`needs` が `replicas` を超えるか、複製を置く単位が `replicas` に満たない |
| `SpreadUnplaced` | エラー | `spreadOver` のあるロールのメンバーが、その階層のドメインちょうど 1 つの中にない。位置はメンバーの宣言 |
| `PrimaryMissing` | エラー | `mode: "failover"` なのに `primary` を付けたメンバーがないロール |
| `PrimaryAmbiguous` | エラー | `primary` を付けたメンバーが 2 つ以上あるロール |
| `SwitchoverMissing` | エラー | `mode: "failover"` なのに `switchover` がないロール |
| `FailoverNeedsOne` | エラー | `mode: "failover"` なのに `needs` が 1 でないロール |
| `MaxLagMissing` | エラー | `replication: "async"` なのに `maxLag` がないロール |
| `BackupIntervalMissing` | エラー | `backsUp` の項目を持つコンポーネントに `backupInterval` がない。項目ごとに 1 回 |
| `DetectionMissing` | エラー | `corrupts` の項目を持つのに `maxDetection` がないシナリオ |
| `RetentionMissing` | エラー | `corrupts` されるロールを `backsUp` するのに `retention` がないコンポーネント。コンポーネントごとに 1 つ出す |
| `DegradedBelowUnderNeeds` | エラー | `degradedBelow` が `needs` を下回るロール。位置は `degradedBelow` の名前 |
| `UnplacedComponent` | 警告 | どのドメインにも置かれず、`scope` も持たないコンポーネント |
| `OrphanComponent` | 警告 | どのロールにも属さず、`backsUp` もせず、経路のホップにも接続の端点にもならず、`guardedBy`、`forwardsTo`、`deliversTo` のどれも持たず、`resistsCompromise` の標的でも、ファイアウォールの `allows` やチャネルの `senders` に名指しされたものでもないコンポーネント |
| `UnusedBackupClause` | 警告 | `backupInterval`、`maxRestore`、`retention` のどれかを持つのに、どのロールも `backsUp` しないコンポーネント。どの検査もその項目を読まない |
| `DegradedBelowUnreachable` | 警告 | `degradedBelow` がメンバー数 (`replicas` のあるロールでは `replicas`) を超えるロール。そのロールは決して `up` にならない。位置は `degradedBelow` の名前 |
| `DegradedBelowUnderSla` | 警告 | `avail`、`impact`、`verify` を `--basis sla` で実行したとき、`sla` を持つロールが `needs` を超える `degradedBelow` を持ち、サービスの回路がそのロールを読む。契約がメンバーを覆うので、レベルの読みは余裕を失ったことを見ない。ロールごとに 1 つ、名前順。`check`、`cuts`、`--basis estimate` では出さない。`UnusedBackupClause` と同じく、書いた項目をどの検査も読まないことを知らせる |
| `VacuousScenario` | 警告 | どのサービスにも接続にも当たる基本事象を持たないシナリオ。数値を持たないネットワークを `fails` か `destroys` に書いたときは、そのネットワークの名前の位置にも出す |
| `UnusedInterface` | 警告 | どの宣言の型でもなく、どの `interface` の親でもない `interface` |
| `Unguarded` | 警告 | 乗っ取れる部品で `guardedBy` のないものに、どれかの `resistsCompromise` の起点から、何でも乗っ取ってよいときに攻撃者が接続できる。部品ごとに 1 つ。`check`、`compromise`、`verify` だけが出す。[compromise.md](./compromise.md#診断) |
| `Untyped` | 警告 | `type` も `compromisable` もない部品に、`Unguarded` と同じ条件で攻撃者が接続できる。部品ごとに 1 つ。型がないので乗っ取れないとみなしたことを知らせる。書き漏れで安全と言いすぎないためで、`type` か `compromisable` を書けば消える。`check`、`compromise`、`verify` に出る |
| `UnrestrictedChannel` | 警告 | `deliversTo` を持ち、`senders` も `sendersAll` もない部品。誰でもメッセージを入れられるとみなしたことを知らせる。チャネルごとに 1 つ。`check`、`compromise`、`verify` に出る ([compromise.md](./compromise.md#s3-の診断)) |
| `PerfectSla` | 警告 | `avail`、`impact`、`verify` を `--basis sla` で実行したとき、検査の対象が依存する事象の `sla` が 100。事象ごとに 1 つ。`check`、`cuts`、`--basis estimate` では出さない。依存の意味は [cloudflare.md](./cloudflare.md#100-の-sla-の警告) にある |

`DriftMissing`、`DriftMismatch`、`DriftKind`、`DriftUnmodeled` は、`infracle drift` だけが出す診断で、`check` や `verify` は出しません。意味は [terraform.md](./terraform.md#食い違いの検査) にあります。

`VacuousScenario` は基底によらず、soft 依存を含めた構造で判定します。`corrupts` のロールのすべてのメンバーは、`survives` と同じく、止まる事象として数えます。エラーがあるときは判定しません。

## `// expect` ヘッダ

サンプルは先頭行に、期待する判定を書きます。

```text
// expect: slo Checkout met; outages Checkout met; tolerates(Checkout, 1).over("zone") met; survives(Checkout, LoseAz1) met
```

項目は `; ` で区切り、各項目は `<検査> <判定>` です。検査は `slo <Service>`、`outages <Service>` (`maxOutages` の判定)、`survives(S, Sc)`、`tolerates(S, n)` (`.over("level")` と `.fullyUp()` 付きも可)、`meetsRto(S, Sc)`、`meetsRpo(S, Sc)`、`resistsCompromise(T, n) from N` (`N` は起点のネットワークで、`.from` を省いた検査では `Internet`)、`property <Id>` のいずれかです。判定は `met`、`unmet`、`notdecided` のいずれかです。照合は既定の基底で `infracle verify` を実行して行います。`crates/infracle-cli/tests/samples.rs` が全サンプルで照合します。
