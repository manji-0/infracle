# 侵害耐性: 重要なデータへの到達

<!-- constrained-by ./network.md#経路の選び方 -->
<!-- constrained-by ./language-reference.md#検査 -->

この文書は、攻撃者がいくつのコンポーネントを乗っ取れば重要なデータに届くかを求める検査を定めます。これまでの検査は「止まる」ことを扱いました。この検査は「乗っ取られる」ことを扱います。

## 問い

「インターネットにいる攻撃者は、1 台を乗っ取るだけで注文 DB に接続できるか。できるなら、どの 1 台か」に答えます。

故障の最小カットセットと同じ形で答えます。**最小侵害集合**は、攻撃者がそれをすべて乗っ取れば標的に届き、どの 1 つを除いても届かなくなるコンポーネントの集合です。大きさ 1 の最小侵害集合は、単一の侵害点です。

## 方針

- **届くかどうかは、経路とファイアウォールの両方で決めます。** 経路は [network.md](./network.md#経路の選び方) の規則をそのまま使います。ファイアウォールは、この文書で言語に加えます。
- **乗っ取った部品は、次の足場になります。** 足場から、経路とファイアウォールが許す部品に接続できます。接続できる部品を乗っ取ることが、1 回の侵害です。
- **標的に接続できれば、届いたとします。** ファイアウォールが許す接続元は、正規の利用者として認証情報を持つとみなします。認証情報と権限 (IAM) は、後の段で扱います。
- **分からないものは、届く側に倒します。** 可用性の検査では、分からない冗長性を数えませんでした。この検査では、分からない制限を数えません。ファイアウォールのない部品は、誰からでも接続できるとみなします。ポート、外向きの規則、ネットワーク ACL も読みません。どれも、実際より届きやすく見せる側の近似です。
- **故障は考えません。** すべての部品と経路が動いている状態で、届くかどうかを調べます。

## 言語への追加

| 追加 | 付く先 | 値 | 意味 |
|---|---|---|---|
| 型 `Firewall` | (根の型) | | 接続を受け入れる規則。基本事象にならない。項目は `label`、`allows`、`allowsAll`、`description`、`terraform` |
| 項目 `allows` | `Firewall` | `Firewall`、`Component`、`Network` の並び | 接続を許す発信元 |
| 項目 `allowsAll` | `Firewall` | 真偽 | 真なら、すべての発信元を許す。`0.0.0.0/0` を許す規則 |
| 項目 `guardedBy` | `Component` | `Firewall` の並び | この部品への接続を受け入れる規則。どれか 1 つが許せば許す |
| 項目 `forwardsTo` | `Component` | `Role` の並び | この部品が受けた要求を、ロールのメンバーに中継する。ロードバランサーとリバースプロキシ |
| 項目 `compromisable` | `Component` | 真偽 | 乗っ取れるかどうか。既定は `type` で決まる ([部品の役割](#部品の役割))。書けば、型の規則を上書きする |
| 検査 `resistsCompromise` | | `(Component か Role, n)` | 攻撃者が n 個以下の部品を乗っ取っても、標的に接続できない、というアサーション |
| チェーンメソッド `.from(N)` | `resistsCompromise` | `Network` | 攻撃者がいるネットワーク。省くと `Internet` という名前のネットワーク |

**発信元の許し方:** ファイアウォール `F` が発信元 `P` を許すのは、次のどれかのときです。

- `F` の `allowsAll` が真。
- `F` の `allows` に `P` 自身がある。
- `F` の `allows` に、`P` の `guardedBy` のファイアウォールがある。AWS のセキュリティグループを発信元に書く規則と同じです。`F` 自身を書けば、`F` が守る部品どうしの接続を許します。
- `F` の `allows` に、`P` が付くネットワーク (`P` が攻撃者の起点なら、そのネットワーク) か、その祖先がある。CIDR を発信元に書く規則と同じです。

`allows: [Internet]` は、`Internet` というネットワークにいる発信元だけを許します。`0.0.0.0/0` は内部の発信元も含むので、`allowsAll: true` と書きます。

**検査が読まないもの:** `allows` と `allowsAll` のないファイアウォールは、何も許しません。`guardedBy` のない部品は、誰からでも接続できます。

### 部品の役割

**乗っ取れるのは、コードを動かす部品 (コンピュート) だけです。** 攻撃者は、届いた要求でコードを実行させる脆弱性 (RCE) を突いて、コンピュートを乗っ取るとみなします。部品の `type` が `"vm"`、`"container"`、`"function"` のどれかならコンピュートで、乗っ取れます。それ以外 (ロードバランサー、NAT ゲートウェイ、DB、オブジェクトストレージ、CDN など) は乗っ取らず、標的と中継にだけなります。ロードバランサーなどの境界面に接続するコンピュートは、この規則で自動的に乗っ取れる側になります。`type` のない部品は乗っ取らない側に数え、攻撃者が接続できるなら `Untyped` の警告で知らせます。型で決まらないもの (VM で動く NAT インスタンスを `type: "nat"` で書いた場合、取引先のサーバー、オンプレミスの機器) は、宣言に `compromisable: true` か `compromisable: false` を書いて決めます。

| 部品 | 振る舞い |
|---|---|
| `forwardsTo` がある (中継) | 接続できれば、その部品の名で、`forwardsTo` のメンバーに接続できる。乗っ取りは要らない。メンバーがまた中継なら、同じくその名で先に進む (Cloudflare → ロードバランサー → app) |
| 乗っ取れる | 接続できれば、1 回の侵害で乗っ取れる。乗っ取ると、自分の `attaches` から次の部品に接続できる。中継でもあれば、両方の道がある |
| 乗っ取れない | 乗っ取らない。標的にはなる |

- **組み込みの型:** 組み込みの型は `type` を持つので、同じ規則で決まります。コンピュートになるのは 9 つ (`aws.Ec2Instance`、`aws.EcsTask`、`aws.Lambda`、`gcp.GceInstance`、`gcp.GceMemoryOptimizedInstance`、`gcp.CloudRun`、`gcp.CloudRunGpu`、`gcp.CloudRunGpuZonalRedundancy`、`gcp.CloudFunctions`) で、どれも `type` が `"vm"`、`"container"`、`"function"` のどれかです。プリセットには何も足しません。
- **ロールとリンクとネットワーク:** `compromisable` は `Component` の項目です。ロールのメンバーは、それぞれの `type` で決まります (RDS Multi-AZ のプライマリとスタンバイは `"rdbms"` なので乗っ取りません)。`Link` と `Network` は乗っ取りの対象にしません。接続を運ぶだけで、足場になるコードを動かさないからです。リンクの向こうの攻撃者は、`.from` でそのネットワークを起点にして書きます。
- 中継をたどるとき、次の接続の発信元は中継の部品です。ロードバランサーの背後の部品のファイアウォールが、ロードバランサーのセキュリティグループを許していれば、攻撃者はロードバランサーを通って背後に要求を送れます。中継から接続できるのは `forwardsTo` のメンバーだけです。

### 接続できる条件

足場 `P` (攻撃者の起点のネットワーク、乗っ取った部品、通った中継) から部品 `X` に接続できるのは、次の両方が成り立つときです。

1. **経路:** `P` のネットワーク (起点ならそれ自身、部品なら `attaches`) のどれかから、`X` の `attaches` のどれかへ、経路の規則で届く。故障は考えないので、道が 1 本あれば届きます。
2. **ファイアウォール:** `X` に `guardedBy` がないか、そのどれかが `P` を許す。

標的がロールなら、メンバーのどれかに接続できれば届きます。

## 計算

最小侵害集合を、大きさの上限 (`--max-set`、既定 3) まで、正確に求めます。

- 乗っ取れる部品の集合 `S` ごとに、`S` だけを乗っ取ってよいときに攻撃者が着ける足場の閉包を求め、標的に接続できるかを調べます。集合は大きさの小さい順に調べ、すでに見つけた集合を含むものは飛ばします。
- `resistsCompromise(T, n)` は、大きさ n 以下の最小侵害集合がなければ `met` です。足場の閉包は、中継を何段でもたどります。大きさ 0 の集合 (空集合) は、何も乗っ取らずに起点から標的に接続できることを表します。
- `n` が `--max-set` を超えると、`n` までを調べます。
- **届くかどうか分からない標的:** 標的 (ロールならそのメンバーすべて) が `attaches` を持たないと、どこからも経路がなく、誰も届きません。モデルの書き漏れで安全と答えないよう、この検査は `met` にせず `not decided` とし、理由 `the target attaches to no network` を出します。終了コードは [cli-reference.md](./cli-reference.md#終了コード) の規則どおり、ほかに unmet がなければ 2 です。
- 空集合は `{}` と書きます。空集合があれば、それだけが最小侵害集合です。ほかの集合はすべて空集合を含むからです。
- 終了コードは [cli-reference.md](./cli-reference.md#終了コード) の規則のままです。`unmet` が 1 つでもあれば 1 です。`compromise` は `resistsCompromise` の判定だけで決め、`verify` はほかの判定と合わせて決めます。`resistsCompromise` がないモデルでは、`compromise` は判定を出さず 0 で終わります。

[試作](../prototype/compromise_proto.py) は、同じ答えを 2 つの独立な方法で求め、一致を確かめます。集合を数え上げる方法と、足場のグラフの単純道を数え上げて、道ごとに乗っ取った部品を集める方法です。

## 診断

| 診断 | 重さ | 条件 |
|---|---|---|
| `Unguarded` | 警告 | 乗っ取れる部品で `guardedBy` のないものに、どれかの `resistsCompromise` の起点から、何でも乗っ取ってよいときに攻撃者が接続できる。部品ごとに 1 つ。誰からでも接続できるとみなしたことを知らせる。ほかの警告と同じく、`check`、`compromise`、`verify` に出る |
| `Untyped` | 警告 | `type` も `compromisable` もない部品に、`Unguarded` と同じ条件で攻撃者が接続できる。部品ごとに 1 つ。型がないので乗っ取れないとみなしたことを知らせる。書き漏れで安全と言いすぎないためで、`type` か `compromisable` を書けば消える。`check`、`compromise`、`verify` に出る |
| `NoAttackerOrigin` | エラー | `.from` を省いた `resistsCompromise` があり、`Internet` という名前のネットワークがない |
| `WrongKind` | エラー | `guardedBy` にファイアウォールでないもの、`forwardsTo` にロールでないもの、`allows` にファイアウォール、部品、ネットワークのどれでもないもの |
| `InvalidClause` | エラー | `allowsAll: true` と `allows` を両方書いた。`forwardsTo` を持つ部品が、経路のホップでもある |

## コマンド

| コマンド | 出力 |
|---|---|
| `infracle compromise MODEL [--max-set N]` | `resistsCompromise` の検査ごとに、最小侵害集合と判定。集合は、大きさの順、同じ大きさでは名前の順。攻撃者のたどる道は S1 では出さない |
| `infracle verify` | ほかの検査と並べて、`resistsCompromise` の判定 |

出力の例です。

```text
bounds: minimal compromise sets up to size 3; routes and firewalls only, no port, egress rule or credential is read; every element is up
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

resistsCompromise(Orders, 1) from Internet: unmet
  minimal compromise sets (size <= 3): 2
    {AppA}
    {AppC}
```

## 例で確かめる値

<!-- constrained-by #計算 -->

サンプル `samples/compromise/shop.infra` は、次のモデルです。[試作](../prototype/compromise_proto.py) は同じモデルを Python で持ちます。

```ts
const Tokyo: Region = { label: "東京" }
const Az1: Zone = { label: "1a", in: Tokyo }
const Az2: Zone = { label: "1c", in: Tokyo }

const Internet: Network = { label: "インターネット", routes: { PublicA: Igw, PublicC: Igw } }
const CorpLan: Network = { label: "社内 LAN", routes: { Vpc: Vpn } }
const Vpc: Network = { label: "shop VPC", in: Tokyo }
const PublicA: Network = { label: "public (1a)", in: Az1, partOf: Vpc, routes: { default: Igw } }
const PublicC: Network = { label: "public (1c)", in: Az2, partOf: Vpc, routes: { default: Igw } }
const PrivateA: Network = { label: "private (1a)", in: Az1, partOf: Vpc, routes: { default: NatA, CorpLan: Vpn } }
const PrivateC: Network = { label: "private (1c)", in: Az2, partOf: Vpc, routes: { default: NatC, CorpLan: Vpn } }
const Vpn: Link = { label: "社内 VPN", type: "vpn", in: Tokyo, between: [Vpc, CorpLan] }
const Igw: Component = { label: "internet gateway", type: "igw", in: Tokyo, attaches: [Vpc, Internet] }
const NatA: Component = { label: "NAT (1a)", type: "nat", in: Az1, attaches: [PublicA] }
const NatC: Component = { label: "NAT (1c)", type: "nat", in: Az2, attaches: [PublicC] }

const AlbSg: Firewall = { label: "alb", allowsAll: true }
const AppSg: Firewall = { label: "app", allows: [AlbSg] }
const BastionSg: Firewall = { label: "bastion (社内から SSH)", allows: [CorpLan] }
const DbSg: Firewall = { label: "db", allows: [AppSg, BastionSg, ReportsSg] }
const ReportsSg: Firewall = { label: "reports (誤って全開)", allowsAll: true }
const AuditSg: Firewall = { label: "audit", allows: [BastionSg] }

const AppRole: Role = { label: "app", needs: 1 }
const Orders: Role = { label: "注文 DB", needs: 1 }
const Alb: Component = { label: "ALB", type: "lb", in: Tokyo, attaches: [PublicA, PublicC], guardedBy: [AlbSg], forwardsTo: [AppRole] }
const AppA: Component = { label: "app (1a)", type: "vm", in: Az1, attaches: [PrivateA], guardedBy: [AppSg], fulfils: [AppRole] }
const AppC: Component = { label: "app (1c)", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [AppSg], fulfils: [AppRole] }
const Bastion: Component = { label: "踏み台", type: "vm", in: Az1, attaches: [PublicA], guardedBy: [BastionSg] }
const DbA: Component = { label: "DB (1a)", type: "rdbms", in: Az1, attaches: [PrivateA], guardedBy: [DbSg], fulfils: [Orders] }
const DbC: Component = { label: "DB (1c)", type: "rdbms", in: Az2, attaches: [PrivateC], guardedBy: [DbSg], fulfils: [Orders] }
const Reports: Component = { label: "社内レポート", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [ReportsSg] }
const Metrics: Component = { label: "メトリクス (FW なし)", type: "vm", in: Az1, attaches: [PrivateA] }
const Audit: Component = { label: "監査ログ", type: "rdbms", in: Az2, attaches: [PrivateC], guardedBy: [AuditSg] }

resistsCompromise(Orders, 1)
resistsCompromise(Orders, 1).from(CorpLan)
resistsCompromise(Metrics, 1)
resistsCompromise(Reports, 1)
resistsCompromise(Audit, 3)
resistsCompromise(Audit, 1).from(CorpLan)
```

経路は、新しい構文を除いた同じモデルに接続 (`Flow`) を書き、今の `infracle paths` で確かめました。インターネットから踏み台、社内からレポート、`AppA` からメトリクスへは届き、インターネットからレポートへは `Unreachable` です。試作の経路の計算と一致します。

試作の出力です。実装は、これと同じ集合と判定を出すことをテストで確かめます。試作は、モデルを 4 通りに変えた場合も確かめます。CDN を ALB の前に置き、ALB が CDN だけを許すと、注文 DB への集合は変わりません (中継の連鎖)。NAT を `type: "vm"` の NAT インスタンスにすると、メトリクスへの集合に {NatA} が加わります (経路のホップも、コンピュートなら乗っ取れる)。`type` を変えずに NAT に `compromisable: true` を書いても同じです。踏み台に `compromisable: false` を書くと、社内から監査ログへの集合はなくなります。

```text
unguarded: Metrics
resistsCompromise(Orders, 1).from(Internet): unmet  sets: {AppA}, {AppC}
resistsCompromise(Orders, 1).from(CorpLan): unmet  sets: {AppA}, {AppC}, {Bastion}, {Reports}
resistsCompromise(Metrics, 1).from(Internet): unmet  sets: {AppA}, {AppC}
resistsCompromise(Reports, 1).from(Internet): unmet  sets: {AppA}, {AppC}
resistsCompromise(Audit, 3).from(Internet): met  sets: none
resistsCompromise(Audit, 1).from(CorpLan): unmet  sets: {Bastion}
```

- **注文 DB には、app を 1 台乗っ取れば届きます。** 3 層の構成では避けられません。app は正規の利用者として DB に接続するからです。この検査が見つけたいのは、それ以外の道です。
- **社内からは、踏み台とレポートも単一の侵害点です。** レポートのファイアウォールは全開 (`allowsAll`) ですが、プライベートサブネットにあるので、インターネットからは経路がなく届きません。社内からは VPN で届きます。経路とファイアウォールの両方を見る理由です。
- **踏み台の SSH は社内からだけなので、インターネットからは踏み台を経由できません。** 監査ログは踏み台からだけ接続を許すので、インターネットから 3 台を乗っ取っても届きません。
- **メトリクスにはファイアウォールがありません。** app を 1 台乗っ取れば届きます。`Unguarded` の警告が出ます。

**`check` での扱い:** `guardedBy` か `forwardsTo` を持つ部品と、`resistsCompromise` の標的は、ロールを果たさなくても `OrphanComponent` を出しません。セキュリティの検査に使われているからです。新しい構文を除いたサンプルを今の `check` に通すと、`Alb`、`Bastion`、`Reports`、`Metrics`、`Audit` の 5 つが `OrphanComponent` を受けます。S1 では 5 つとも上のどれかに当たるので、サンプルの `check` は次のとおりで、`OrphanComponent` は出ません。

```text
bounds: static checks only; no numeric bound applies
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

ok
```

**既存の出力:** 型の名前 `Firewall` は組み込みの型の名前として予約されます。既存のサンプルとプリセットに `Firewall` という名前の宣言はありません。既存の出力は 1 バイトも変えません。プリセットも変えません。

## 段階

1. **S1 (実装済み):** 言語への追加、計算、`infracle compromise`、`verify` の判定、サンプル。手で書いたモデルで動かします。テストは `crates/infracle-cli/tests/compromise.rs` で、サンプルと 4 つの変形と、試作の `office` モデル (`python3 prototype/compromise_proto.py office`) を、試作の出力 (`crates/infracle-cli/tests/oracle/compromise*.txt`) と照らします。
2. **S2:** Terraform からの生成と食い違いの検査。`aws_security_group` とその規則、`google_compute_firewall` (タグとサービスアカウントで対象と発信元を決める)、ロードバランサーの `forwardsTo` (AWS のリスナーのターゲットグループ、GCP のバックエンドサービス、Cloudflare のロール)。GCP の拒否の規則と優先度は、許す側に倒して読みます。
3. **後の段:** 集合ごとに攻撃者のたどる道を出すこと、認証情報と権限 (IAM のロール、サービスアカウント、鍵)、ポート、外向きの規則、乗っ取りの難しさの重み。

### S1 で解釈した点

<!-- constrained-by #言語への追加 -->
<!-- constrained-by #計算 -->
<!-- constrained-by #診断 -->

この文書が決めていない点は、安全を少なく言う側 (届くと数える側) で読みました。出力の形だけに関わる点は、既存の出力を変えない側で決めました。

- **`type` の比べ方:** `"vm"`、`"container"`、`"function"` と文字どおり (大文字と小文字を区別して) 比べます。`type` を書かない部品は、`compromisable: true` を書かなければ乗っ取れません。
- **`not decided` の出力:** 検査の行は `resistsCompromise(T, n) from N: not decided (the target attaches to no network)` で、ほかの `not decided` と同じく理由を括弧に入れます。調べていないので、集合の数の行と集合は出しません。`verify` でも同じ判定で、終了コードは unmet、not decided、met の順に優先します。ロールは、メンバーのどれかが `attaches` を持てば、ふつうに調べます。
- **`guardedBy: []`:** 空の並びは `guardedBy` がないのと同じに読みます。誰からでも接続でき、`Unguarded` の対象です。何も許さないと読むと、書き損じで安全に見えるからです。
- **`allowsAll: false`:** `allows` と並べて書いても誤りにしません。`InvalidClause` は `allowsAll: true` と `allows` の組だけです。
- **発信元がネットワークの起点のとき:** ファイアウォールを発信元に書く規則と部品を書く規則は、起点 (ネットワーク) には当たりません。起点を許すのは `allowsAll` と、起点かその祖先のネットワークだけです。
- **中継の連鎖:** 中継が自分自身を `forwardsTo` のメンバーに持つときは、自分への中継をたどりません (試作と同じ)。
- **`Internet` が部品などネットワークでない宣言のとき:** `.from` を省いた検査は `NoAttackerOrigin` です。
- **`.from` を 2 回書いたとき:** `InvalidClause` です。
- **`forwardsTo` を持つ部品が経路のホップのとき:** `InvalidClause` は、その部品を書いた経路表のホップの位置に、ホップごとに出します。
- **`n`:** 0 以上の整数です。`n = 0` は空集合 (何も乗っ取らずに届く) があるかを問います。
- **`Unguarded` を出すコマンド:** 診断の表に挙げた `check`、`compromise`、`verify` だけです。`avail`、`cuts`、`impact`、`paths` と、標準エラーを診断だけに使う `diagram` には出しません。`resistsCompromise` のないモデルでは出しません (起点がないため)。
- **`verify` の大きさの上限:** `verify` に `--max-set` はなく、既定の 3 (と、それより大きい `n`) まで調べます。`resistsCompromise` を持つモデルの `verify` だけ、`bounds:` 行の終わりに `; minimal compromise sets up to size 3, routes and firewalls only, no port, egress rule or credential is read; every element is up` が付きます。持たないモデルの出力は変わりません。
- **出力の並び:** `compromise` は検査ごとに空行を置いて、検査の行、集合の数の行 (`minimal compromise sets (size <= L): K`、`L` は `--max-set` と `n` の大きい方)、集合を 1 行ずつ出します。判定が `met` で集合がなくても、数の行 (`0`) は出します。`verify` は、ほかの判定と性質の後に、同じ形の行を空行なしで続けます。名前の順は、名前の文字列の順 (Unicode のコードポイント順) です。
- **出力の例の位置:** 上の出力の例は、診断の位置 (`path:line:col`) を省いていました。ほかの診断と同じく位置を出すので、例を実際の出力に合わせました。

## 範囲に入れないもの

- 脆弱性があるかどうか。接続できる部品は、乗っ取れるとみなします。
- 侵害の確率や攻撃にかかる時間。
- 侵害のあとの可用性 (乗っ取った部品を止める攻撃)。故障のシナリオで書けます。
