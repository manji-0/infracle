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

## S2a: AWS からの生成

<!-- constrained-by #言語への追加 -->
<!-- constrained-by ./terraform.md#対応表-t1aws -->

`infracle import terraform` は、AWS のセキュリティグループとロードバランサーの転送先を、この文書の言語で書きます。`infracle drift` は、`resistsCompromise` を持つモデルについてだけ、それを比べます。GCP は [S2b](#s2b-gcp-からの生成)、Cloudflare は [S2c](#s2c-cloudflare-からの生成) です。

### 言語と S1 への追加

| 追加 | 付く先 | 値 | 意味 |
|---|---|---|---|
| 項目 `keepsSource` | `Component` (`forwardsTo` を持つもの) | 真偽 | 真なら、この中継の先の部品のファイアウォールは、中継自身か、中継に接続した発信元のどちらかを許せば接続を許す。クライアントの IP を保つ Network Load Balancer。`forwardsTo` のない部品に書くと `InvalidClause` |
| `not decided` の理由 `the origin reaches no component` | `resistsCompromise` | | ファイアウォールを無視し、何でも乗っ取ってよいとしても、起点から経路でどの部品にも届かない。T2 の生成は state が示す経路だけを書くので、社内のネットワークには戻りの経路がないことがあり、そのままでは何の知らせもなく `met` になる |
| `OrphanComponent` を出さない部品 | | | S1 の 3 つ (`guardedBy` か `forwardsTo` を持つ、標的) に、ファイアウォールの `allows` に名指しされた部品を加える。生成した外部の発信元と、`/32` の規則で名指しした部品 |

**`keepsSource` の意味:** 中継 `R` に発信元の集合 `K` で着いたとき、`R` から `R` の `forwardsTo` のメンバー `X` への接続は、経路は `R` から調べ、ファイアウォールは `R` か `K` のどれかを許せば許します。`R` に接続したのが `P` なら、`K` は `R` が `keepsSource` を持つとき `{P}` と `P` が持ってきた集合の和で、持たないとき空です。AWS の文書は、クライアントの IP を保つとターゲットにはクライアントのアドレスが見えること ("When you disable client IP preservation, the source IP address is the private IP address of the Network Load Balancer")、また NLB のセキュリティグループをターゲットの規則に書けば、IP を保っていても通ること ("Referencing the security group associated with your Network Load Balancer in the security groups associated with your targets ensures that your targets accept traffic from your Network Load Balancer even if you enable client IP preservation") を書いています。両方を許すのは、この 2 つの文の和です。

### 生成

| state | 生成 |
|---|---|
| `aws_security_group` | `Firewall`。名前は `SecurityGroup` に resource 名 (T1 の名前の規則)。`label` と `terraform` はアドレス |
| 規則 (グループの `ingress`、`aws_security_group_rule` の `type = "ingress"`、`aws_vpc_security_group_ingress_rule`) | `security_group_id` (インラインならそのグループ) の `allows` に、下の規則で発信元を足す。3 つの形は和で読み、同じ発信元は 1 つにする。refresh した state では、別のリソースの規則もグループの `ingress` に現れるので、同じ規則に 2 度会う |
| `aws_instance.vpc_security_group_ids`、`aws_lb.security_groups`、`aws_db_instance.vpc_security_group_ids` | `guardedBy`。RDS の Multi-AZ は、ロールでなくプライマリとスタンバイの部品に書く |
| `aws_lb_listener` と `aws_lb_listener_rule` の `forward` の動作 (`target_group_arn` と `forward.target_group`) | ロードバランサーの `forwardsTo` に、ターゲットグループのロールを足す。ほかの動作 (`redirect`、`fixed_response` など) は何も足さない |
| `load_balancer_type = "network"` で、転送先のターゲットグループのどれかの `preserve_client_ip` が `"false"` でない | `keepsSource: true` |

**発信元の規則:**

- `0.0.0.0/0` と `::/0` は `allowsAll: true`。`allowsAll` のグループは `allows` を書きません。
- `self` はそのグループ自身。
- グループの参照 (`security_groups`、`source_security_group_id`、`referenced_security_group_id`) は、state にあればその `Firewall`。state にないグループ (VPC の既定のグループなど) なら、そのグループを `vpc_security_group_ids` か `security_groups` に持つ部品を並べ、`// note:` を残します。
- プレフィックスリスト (`prefix_list_ids`、`prefix_list_id`) は読めないので `allowsAll` とし、`// note:` を残します。届く側に倒す読みです。
- `/` のない IP アドレス (`10.0.16.2`、`2001:db8::1`) は、そのホスト 1 つを指します。IPv4 は `/32`、IPv6 は `/128` を付けた CIDR と同じ読みで、外部の発信元の名前もメモも、長さを書いた場合と同じです。
- CIDR は、モデルの CIDR を持つネットワーク (state の VPC とサブネットの `cidr_block`、T2 が `cidr` を書いたネットワーク) と照らします。
  1. CIDR に含まれるネットワークがあれば、そのうち最も広いもの (ほかに含まれないもの) をすべて。子のネットワークは祖先を許せば許されるので、祖先だけで足ります。
  2. なければ、`/32` (または `/128`) で、インスタンスの `private_ip` に等しければ、その部品。
  3. なければ、CIDR を含む最も狭いネットワーク。CIDR より広く許すので `// note:` を残します。
  4. どれにも当たらなければ、外部の発信元のコンポーネント `External<CIDR>` (`type: "external"`、`scope: "external"`、`attaches: [Internet]`、`compromisable: true`) を作り、それを許します。取引先のサーバーを乗っ取れる足場として数えます。コンピュートだけを乗っ取るという S1 の規則の、明示した例外です。ファイアウォールがないので `Unguarded` を受けます。

**`guardedBy` を書かない場合:** 部品のグループに state にないものが 1 つでもあれば、`guardedBy` を書かず (誰からでも接続できる)、`// note:` を残します。分かるグループだけを書くと、分からないグループが許す接続を数えず、届く範囲を少なく見積もるからです。グループの属性が state にない部品 (古い fixture) も `guardedBy` を書きません。`security_groups` が空の NLB も書きません。AWS の文書は "If you don't assign a security group to your Network Load Balancer, all client traffic can reach the Network Load Balancer listeners" と書いています。

**ターゲットグループが分からない場合:** `forward` の動作が state にないターゲットグループを指すか、何も指さないときは、`// note:` を残します。ターゲットが state にない (Auto Scaling グループ、IP、Lambda) ターゲットグループは、T1 のとおりメンバーのないロールになり、`RoleUnderfilled` で止まります。

**並び:** `guardedBy`、`forwardsTo`、`keepsSource` は `fulfils` と `terraform` の前に書きます。`Firewall` と外部の発信元は、最後の宣言の後に、それぞれ state の順、CIDR の文字列の順で並べます。`allows` は名前の順です (state はグループの規則の順を保たない)。S2a の `// note:` は、既存の `// note:` の後、`// not modeled:` の前です。生成した 3 つのリソース型は `// not modeled:` から消えます。

### 食い違いの検査

モデルが `resistsCompromise` を 1 つでも持つときだけ、次を比べます。持たないモデルの `drift` の出力は変わりません。セキュリティの項目は、その検査だけが読むからです。

- `terraform` を持つ `Firewall`: `allowsAll` と、`allows` の集合。`allows` の要素は、`terraform` を持つ宣言ならアドレス、外部の発信元なら `label` (CIDR)、`cidr` を持つネットワークならその CIDR で比べます。
- `terraform` を持つ部品の `guardedBy` と、ロールのプライマリとスタンバイの `guardedBy` (T3 の部品の `attaches` と同じく、ロールの宣言の位置に出す)。モデルが書き、state にないファイアウォール (それ自身が `DriftMissing`) は、比べる前に除きます。
- ロードバランサーの `forwardsTo` と `keepsSource`。
- state にあり、どの宣言も書かないセキュリティグループは `DriftUnmodeled` です。

| state の書き換え | 診断 |
|---|---|
| グループ `db` の `ingress` に `0.0.0.0/0` を足す | `DriftMismatch` 1 つ (`SecurityGroupDb` の `allowsAll`) |
| `aws_security_group_rule.db_from_app` を消し、グループ `db` の `ingress` からも消す (refresh の後) | `DriftMismatch` 1 つ (`SecurityGroupDb` の `allows`) |
| `aws_instance.reports` の `vpc_security_group_ids` に `bastion` のグループを足す | `DriftMismatch` 1 つ (`InstanceReports` の `guardedBy`) |
| `aws_db_instance.orders` の `vpc_security_group_ids` を `app` のグループにする | `DriftMismatch` 1 つ (`DbInstanceOrders`、部品の `guardedBy`) |
| リスナー `https` の転送先を `batch` のターゲットグループにする | `DriftMismatch` 1 つ (`LbAlb` の `forwardsTo`) |
| ターゲットグループ `batch` の `preserve_client_ip` を `"false"` にする | `DriftMismatch` 1 つ (`LbNlb` の `keepsSource`) |
| `aws_security_group.bastion` を消す (インスタンスは ID を持ったまま) | `DriftMissing` 1 つ |
| 何も守らないグループを足す | `DriftUnmodeled` 1 つ |
| モデルから `resistsCompromise` を除き、上のどれかをする | 消したリソースの `DriftMissing` のほかは診断なし |

### S2a の例

<!-- constrained-by #s2a-aws-からの生成 -->
<!-- constrained-by ./terraform.md#入口と転送先 -->

[secure.tf](../prototype/terraform/secure.tf) は、shop.tf から Direct Connect を除き、3 つの形のセキュリティグループ、踏み台、レポート、メトリクス (グループを書かないので VPC の既定のグループ)、グループのない NLB の背後の batch を足した構成です。provider 6.x で認証なしに取った本物の `plan` を、[make_secure_state.py](../prototype/terraform/make_secure_state.py) が apply と refresh の後の state ([secure.tfstate.json](../prototype/terraform/secure.tfstate.json)) にします。[sg_import.py](../prototype/terraform/sg_import.py) は、今の生成の出力にこの節の規則を足す試作で、期待する出力の全体は [secure.expected.infra](../prototype/terraform/secure.expected.infra) です。セキュリティの部分は次のとおりです。

```ts
const LbAlb: Component = { label: "aws_lb.alb", type: "lb", in: ApNortheast1, attaches: [SubnetPublicA, SubnetPublicC], guardedBy: [SecurityGroupAlb], forwardsTo: [LbTargetGroupApp], requires: [LbTargetGroupApp], fulfils: [LbAlbEntry], terraform: "aws_lb.alb" }
const LbAlbEntry: Role = { label: "aws_lb.alb (entry)", needs: 1 }
const LbNlb: Component = { label: "aws_lb.nlb", type: "lb", in: ApNortheast1, attaches: [SubnetPublicA, SubnetPublicC], forwardsTo: [LbTargetGroupBatch], keepsSource: true, requires: [LbTargetGroupBatch], fulfils: [LbNlbEntry], terraform: "aws_lb.nlb" }
const LbNlbEntry: Role = { label: "aws_lb.nlb (entry)", needs: 1 }
const SecurityGroupAlb: Firewall = { label: "aws_security_group.alb", allowsAll: true, terraform: "aws_security_group.alb" }
const SecurityGroupApp: Firewall = { label: "aws_security_group.app", allows: [SecurityGroupAlb, SecurityGroupApp], terraform: "aws_security_group.app" }
const SecurityGroupBastion: Firewall = { label: "aws_security_group.bastion", allows: [Cidr192_168_0_0_16], terraform: "aws_security_group.bastion" }
const SecurityGroupBatch: Firewall = { label: "aws_security_group.batch", allows: [External198_51_100_0_24], terraform: "aws_security_group.batch" }
const SecurityGroupDb: Firewall = { label: "aws_security_group.db", allows: [InstanceBastion, SecurityGroupApp, SecurityGroupReports], terraform: "aws_security_group.db" }
const SecurityGroupReports: Firewall = { label: "aws_security_group.reports", allowsAll: true, terraform: "aws_security_group.reports" }
const External198_51_100_0_24: Component = { label: "198.51.100.0/24", type: "external", scope: "external", attaches: [Internet], compromisable: true }
// note: aws_instance.metrics: security group sg-default-shop is no security group of the state, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect
```

ロードバランサーの `requires` と入口のロール (`LbAlbEntry`、`LbNlbEntry`) は、侵害の道ではなく可用性のために P21 が足します ([terraform.md の入口と転送先](./terraform.md#入口と転送先))。

[secure.intent.infra](../prototype/terraform/secure.intent.infra) の 3 つの検査の答えです。`keepsSource` を除いたモデルを S1 の実装に通した答え (下の 1 行目と、batch が `met` になること) と、試作の `keepsSource` の変形 (取引先 → NLB → batch) から求めました。

```text
resistsCompromise(DbInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppC}, {External198_51_100_0_24, InstanceBatch, InstanceReports}
resistsCompromise(DbInstanceOrders, 1) from Cidr192_168_0_0_16: not decided (the origin reaches no component)
resistsCompromise(InstanceBatch, 1) from Internet: unmet  sets: {External198_51_100_0_24}
```

- **取引先を乗っ取れば、3 台で注文 DB に届きます。** NLB はクライアントの IP を保つので、取引先だけを許す batch のグループが、NLB を通った取引先からの接続を許します。batch は全開のレポートと同じサブネットにあり、DB はレポートのグループを許します。`keepsSource` がなければ、この道は見えません。
- **社内からの検査は `not decided` です。** T2 の生成は、社内のネットワークから VPC への経路を書きません (state が示さない)。社内のネットワークの `routes` を手で書けば調べられます。
- 警告は、`InstanceMetrics` (既定のグループで `guardedBy` なし) と `External198_51_100_0_24` の `Unguarded` です。`InstanceMetrics` は T1 のとおり `OrphanComponent` も受けます。

**既存の出力:** `import.shop.out` に `// note: aws_lb_listener.http: a forward action names no target group the state has` の 1 行が加わります (shop の fixture のリスナーは、ターゲットグループを持たない)。ほかの出力は 1 バイトも変えません。

## S2b: GCP からの生成

<!-- constrained-by #s2a-aws-からの生成 -->
<!-- constrained-by ./terraform.md#t3-の対応表 -->

`infracle import terraform` は、GCP の VPC ファイアウォール規則と、転送ルールからバックエンドサービスへの転送先を、この文書の言語で書きます。言語には、パススルーのロードバランサーを書く項目 `passthrough` を 1 つ足します。ほかは S2a の `Firewall`、`guardedBy`、`forwardsTo` で書けます。`infracle drift` は、S2a と同じく `resistsCompromise` を持つモデルについてだけ比べます。

### 言語と S1 への追加 (S2b)

| 追加 | 付く先 | 値 | 意味 |
|---|---|---|---|
| 項目 `passthrough` | `Component` (`forwardsTo` を持つもの) | 真偽 | 真なら、この中継の先の部品のファイアウォールは、中継に接続した発信元のどれかを許すときだけ接続を許す。中継自身は発信元にならない。GCP のパススルーの Network Load Balancer。`forwardsTo` のない部品に書くか、`keepsSource: true` と両方書くと `InvalidClause` |

**`keepsSource` との違い:** S2a の `keepsSource` は、中継自身か持ってきた発信元のどちらかを許せば通します。AWS の NLB は、セキュリティグループで NLB 自身を許す書き方があるからです。GCP のパススルーの LB は、パケットに自分のアドレスを書きません。`keepsSource` で書くと、LB が付くサブネットを許すだけの規則が、LB を通るすべての発信元を許してしまいます。外部のパススルー LB なら、インターネットから何も乗っ取らずに届く (`{}`) と答えます。`passthrough` は、発信元の集合 `K` の作り方は `keepsSource` と同じで (中継に接続した者と、それが持ってきた集合の和)、ファイアウォールは `K` だけで決めます。経路は、`keepsSource` と同じく中継から調べます。[試作](../prototype/compromise_proto.py) の変形 (`variant passthrough`) が、両方の読みの違いを確かめます。

### GCP の規則の読み方

GCP の VPC ファイアウォールは、AWS のセキュリティグループと形が違います。provider の属性の説明と Google の文書から、次のとおり読みます。

- **規則はネットワークに付きます。** 対象はネットワークタグかサービスアカウントで選び、対象を書かない規則はネットワークのすべてのインスタンスに当たります (`target_tags` の説明: "If no targetTags are specified, the firewall rule applies to all instances on the specified network")。
- **どの許可にも当たらない受信は拒まれます。** VPC には受信を拒む暗黙の規則があります ([VPC firewall rules](https://docs.cloud.google.com/firewall/docs/firewalls))。S1 は `guardedBy` のない部品を誰からでも接続できると読むので、当たる規則のないインスタンスには、何も許さない `Firewall` を書きます。
- **state にない規則は見えません。** AWS のグループは refresh の後の `ingress` にすべての規則を映しますが、GCP のネットワークは自分の規則を映しません。別の state やコンソールで作った規則は見えないので、「state に規則がない」を「拒否」と読むと、黙って安全と答えるおそれがあります。そこで、state が規則を 1 つも持たないネットワークは、規則が分からないとみなします。1 つでも持つネットワークは、その state で規則を管理しているとみなし、暗黙の拒否を書きます。そのときも、state の外の規則は見えないとメモを残します。
- **発信元は和です。** `source_ranges` と `source_tags` (または `source_service_accounts`) は、どれかに当たれば許します (`source_ranges` の説明: "The connection does not need to match both properties for the firewall to apply")。
- **拒否と優先度は読みません。** 同じ優先度では拒否が許可に勝ちます (`priority` の説明: "DENY rules take precedence over ALLOW rules having equal priority")。この段は許可の規則だけで決め、拒否の規則にはメモを残します。届く側に倒す読みです。
- **無効の規則は効きません。** (`disabled` の説明: "the firewall rule is not enforced and the network behaves as if it did not exist")。読まないのが正確です。

### S2b の生成

| state | 生成 |
|---|---|
| `google_compute_firewall` (`direction` が `INGRESS`、`allow` がある、`disabled` が偽) | `Firewall`。名前は `Firewall` に resource 名 (T1 の名前の規則)。`label` と `terraform` はアドレス。発信元は下の規則で `allows` か `allowsAll` に書く |
| 同 (`deny` がある、または `disabled` が真) | 書かず、`// note:` を残す |
| 同 (`direction` が `EGRESS`) | 書かない。メモも残さない。S1 は外向きの規則を読まない |
| `google_compute_instance` | `guardedBy` に、ネットワークインターフェースのネットワークに付く `Firewall` のうち対象が当たるものを、名前の順に。対象は、`target_tags` があればタグのどれかを持つこと、`target_service_accounts` があれば `service_account[].email` がどれかに等しいこと、どちらもなければすべて |
| 当たる規則のないインスタンス (ネットワークが state の規則を 1 つ以上持つ) | `guardedBy` に、ネットワークごとの暗黙の拒否 `<ネットワークの宣言の名前>ImpliedDeny`。宣言は `const NetworkShopImpliedDeny: Firewall = { label: "google_compute_network.shop (implied deny)" }` の形で、`allows` も `terraform` も書かない。使うネットワークごとに 1 つで、ネットワークごとに `// note:` を 1 つ残す (state の外の規則は見えない) |
| 転送ルール (`google_compute_global_forwarding_rule`、`google_compute_forwarding_rule`) の `target` が HTTP(S) プロキシ (`google_compute_target_http_proxy`、`google_compute_target_https_proxy`、`google_compute_region_target_http_proxy`、`google_compute_region_target_https_proxy`) | `forwardsTo` に、プロキシの URL マップ (`google_compute_url_map`、`google_compute_region_url_map`) の `default_service`、`path_matcher[].default_service`、`path_matcher[].path_rule[].service`、`path_matcher[].route_rules[].service` のバックエンドサービスのロール |
| `target` が TCP か SSL のプロキシ (`google_compute_target_tcp_proxy`、`google_compute_target_ssl_proxy`、`google_compute_region_target_tcp_proxy`) | `forwardsTo` に、プロキシの `backend_service` のロール |
| `backend_service` を持つ転送ルール (パススルーのロードバランサー) | `forwardsTo` にそのロールと、`passthrough: true` |

**転送先が分からない場合:** 次のときは `// note:` を残します。メモのない転送ルールで、攻撃の道を黙って落とさないためです。

- `target` がターゲットプール (`targetPools`) かターゲットインスタンス (`targetInstances`)。この段は読みません。
- `target`、URL マップ、バックエンドサービスが state にない。
- URL マップにルートアクション (`default_route_action`、`route_action`) がある。重み付きのバックエンドサービスは読みません。

バックエンドのインスタンスが state にない (マネージドインスタンスグループ) なら、T3 のメモのとおりメンバーのないロールになり、`RoleUnderfilled` で止まります。インスタンスは intent に手で書きます ([S2b の例](#s2b-の例))。

**発信元の規則:** `source_ranges` の CIDR は、上から順に照らし、最初に当たったもので決めます。

1. `0.0.0.0/0` と `::/0` は `allowsAll: true`。`/` のない IP アドレスは、IPv4 なら `/32`、IPv6 なら `/128` の CIDR と同じに読みます (S2a と同じ)。CIDR としても IP アドレスとしても読めない値は `allowsAll` とし、`// note:` を残します。
2. Google のフロントエンドとヘルスチェックの範囲 (`130.211.0.0/22`、`35.191.0.0/16`) に含まれる CIDR は、グローバルの外部ロードバランサー (`google_compute_global_forwarding_rule` で、`load_balancing_scheme` が `EXTERNAL` か `EXTERNAL_MANAGED`、`target` がプロキシ) をすべて許します。グローバル外部 Application Load Balancer のバックエンドへの接続はこの範囲から来ます ([External Application Load Balancer overview](https://docs.cloud.google.com/load-balancing/docs/https))。該当する LB がなければ何も許さず、`// note:` を残します。この範囲は Google のもので、攻撃者の足場にはならないからです。ほかの利用者の LB がインターネット NEG から外部 IP に送る接続は、別の範囲 (`34.96.0.0/20`、`34.127.192.0/18`) から来ます ([Internet network endpoint groups overview](https://docs.cloud.google.com/load-balancing/docs/negs/internet-neg-concepts))。
3. Identity-Aware Proxy の TCP 転送の範囲 (`35.235.240.0/20`) に含まれる CIDR は、何も許さず `// note:` を残します。IAP を通る道は、この段では見えません ([範囲に入れないもの](#範囲に入れないもの))。
4. プロキシ専用サブネット (`purpose` が `REGIONAL_MANAGED_PROXY`、`GLOBAL_MANAGED_PROXY`、`INTERNAL_HTTPS_LOAD_BALANCER` のサブネットワーク) と重なる CIDR は、そのサブネットを使うロードバランサーを許します。使う LB は、同じネットワークの転送ルールで、`load_balancing_scheme` が `INTERNAL_MANAGED` か `EXTERNAL_MANAGED`、`target` がプロキシのものです。`GLOBAL_MANAGED_PROXY` ならグローバルの転送ルール、ほかは同じリージョンの転送ルールです。使う LB がなければ `// note:` を残します。CIDR がプロキシ専用サブネットに含まれるならここで決まり、より広ければ 5 も照らして和を取ります。
5. 残りは S2a の CIDR の規則 1〜4 です。照らすネットワークは、プロキシ専用でないサブネットワークの `ip_cidr_range` と、`cidr` を書いたネットワークです。`/32` (または `/128`) はインスタンスの `network_interface[].network_ip` と照らします。どれにも当たらなければ、外部の発信元 `External<CIDR>` を作ります。

タグとサービスアカウントの発信元は、次のとおりです。

- `source_tags`: 規則と同じネットワークのインスタンスで、タグのどれかを持つもの。
- `source_service_accounts`: 規則と同じネットワークのインスタンスで、`service_account[].email` がどれかに等しいもの。
- インスタンステンプレート (`google_compute_instance_template`、`google_compute_region_instance_template`) がそのタグかサービスアカウントを持てば、`// note:` を残します。テンプレートのインスタンスは state にないので許せません。

**`guardedBy` を書かない場合:** S2a と同じく、当たる規則が分からないインスタンスには `guardedBy` を書かず (誰からでも接続できる)、`// note:` を残します。

- ネットワークインターフェースのネットワークが state にない (`default` ネットワーク、共有 VPC のホストプロジェクトのネットワーク)。
- ネットワークが state の規則 (`google_compute_firewall`。許可、拒否、無効、外向きのどれでも) を 1 つも持たない。
- ネットワークにファイアウォールポリシーが付く (`google_compute_network_firewall_policy_association` か `google_compute_region_network_firewall_policy_association` の `attachment_target`)。この段はポリシーの規則を読まないので、それが許す接続が分かりません。

**テンプレートに当たる規則:** 対象 (`target_tags` か `target_service_accounts`) がインスタンステンプレートに当たる規則には、`// note:` を残します。テンプレートのインスタンスは state になく、手で書くときに `guardedBy` に入れる規則を、このメモで知らせます。

**Cloud SQL:** `google_sql_database_instance` には `guardedBy` を書きません。プライベート IP は Google 側のネットワークにピアリングでつながり ([Learn about using private IP](https://docs.cloud.google.com/sql/docs/postgres/private-ip))、利用者の VPC の規則がその受信を決めるかを、この段は確かめていません。公開 IP の承認済みネットワーク (`authorized_networks`) も読みません。分からないものは届く側に倒すので、経路が届く者は誰でも接続できると読みます。

**並び:** `guardedBy` は名前の順です。暗黙の拒否だけのインスタンスでは、ネットワークインターフェースの順です。`forwardsTo` は見つけた順 (URL マップでは上の表の順) で、同じロールは 1 つにします。`guardedBy`、`forwardsTo`、`passthrough` は `fulfils` と `terraform` の前に書きます。`Firewall` は state の順、暗黙の拒否は state のネットワークの順、外部の発信元は CIDR の文字列の順に、最後の宣言の後に並べます。S2b の `// note:` は、既存の `// note:` の後、`// not modeled:` の前に、転送ルール (state の順)、規則 (state の順)、インスタンス (state の順)、テンプレートに当たる規則 (規則の state の順) の順で並べ、同じ文は 1 つにします。`google_compute_firewall` は、どの規則も `// not modeled:` から消えます (許可は `Firewall` に、拒否と無効はメモに、外向きは `bounds:` 行の「外向きの規則は読まない」に当たる)。

**メモの文:** [gfw_import.py](../prototype/terraform/gfw_import.py) の文のとおりです。

### S2b の食い違いの検査

<!-- constrained-by #食い違いの検査 -->

S2a と同じく、モデルが `resistsCompromise` を 1 つでも持つときだけ比べます。

- `terraform` を持つ `Firewall`: `allowsAll` と、`allows` の集合。要素の比べ方は S2a のとおりです (`terraform` を持つ宣言はアドレス、外部の発信元は `label`)。
- `google_compute_instance` の部品の `guardedBy`。暗黙の拒否は `label` で比べます。モデルが書き、state では `Firewall` にならない (ない、無効、拒否、外向き) ファイアウォールは、比べる前に除きます。
- 転送ルールの `forwardsTo` と `passthrough`。
- state の規則でモデルの `Firewall` が `Firewall` にならないもの (無効、拒否、外向き) は `DriftKind` です。Cloudflare の無効のロードバランサーと同じく、黙って通しません。
- state にあり、どの宣言も書かない、有効な受信の許可の規則は `DriftUnmodeled` です。

[gsecure.tfstate.json](../prototype/terraform/gsecure.tfstate.json) と、下の例のモデルで確かめる表です。

| state の書き換え | 診断 |
|---|---|
| `allow_ssh` の `source_ranges` を `["192.0.2.0/24"]` にする | `DriftMismatch` 1 つ (`FirewallAllowSsh` の `allowsAll`) |
| `allow_reports_from_app` の `source_service_accounts` を reports のサービスアカウントにする | `DriftMismatch` 1 つ (`FirewallAllowReportsFromApp` の `allows`) |
| `bastion` の `tags` に `"app"` を足す | `DriftMismatch` 1 つ (`InstanceBastion` の `guardedBy`) |
| `allow_ssh` の `disabled` を真にする | `DriftKind` 1 つ (`FirewallAllowSsh`)。`InstanceBastion` の `guardedBy` は、比べる前に `FirewallAllowSsh` を除くので一致する |
| `google_compute_firewall.allow_partner` を消す | `DriftMissing` 1 つ |
| URL マップ `app` の `host_rule` と `path_matcher` を消す | `DriftMismatch` 1 つ (`GlobalForwardingRuleApp` の `forwardsTo`) |
| 転送ルール `batch` の `backend_service` を `admin` のバックエンドサービスにする | `DriftMismatch` 1 つ (`ForwardingRuleBatch` の `forwardsTo`) |
| ネットワーク `ops` に、対象のない許可の規則を足す | `DriftUnmodeled` 1 つと、`DriftMismatch` 1 つ (`InstanceMetrics` の `guardedBy`、モデルは暗黙の拒否) |
| ネットワーク `shop` にファイアウォールポリシーを付ける | `DriftMismatch` 4 つ (`InstanceAppA`、`InstanceAppB`、`InstanceBastion`、`InstanceReports` の `guardedBy`、state はなし) |
| 対象のタグが `"nothing"` の許可の規則を足す | `DriftUnmodeled` 1 つ |
| モデルから `resistsCompromise` を除き、上のどれかをする | 消したリソースの `DriftMissing` のほかは診断なし |

### S2b の例

<!-- constrained-by #s2b-の生成 -->
<!-- constrained-by ./terraform.md#入口と転送先 -->

[gsecure.tf](../prototype/terraform/gsecure.tf) は、gshop.tf にファイアウォール規則、タグ、サービスアカウント、プロキシ専用サブネット、リージョンの内部 Application Load Balancer、URL マップのパスマッチャー、2 つのインスタンス (reports と、別のネットワーク `ops` の metrics) を足した構成です。provider 7.46.2 で認証なしに取った本物の `plan` を、[make_gsecure_state.py](../prototype/terraform/make_gsecure_state.py) が apply と refresh の後の state ([gsecure.tfstate.json](../prototype/terraform/gsecure.tfstate.json)) にします。[gfw_import.py](../prototype/terraform/gfw_import.py) は、今の生成の出力にこの節の規則を足す試作で、期待する出力の全体は [gsecure.expected.infra](../prototype/terraform/gsecure.expected.infra) です。セキュリティの部分は次のとおりです。

```ts
const InstanceAppA: GceInstance = { label: "google_compute_instance.app[\"a\"]", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], terraform: "google_compute_instance.app[\"a\"]" }
const InstanceBastion: GceInstance = { label: "google_compute_instance.bastion", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], guardedBy: [FirewallAllowFromBastion, FirewallAllowSsh], terraform: "google_compute_instance.bastion" }
const InstanceMetrics: GceInstance = { label: "google_compute_instance.metrics", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], guardedBy: [NetworkOpsImpliedDeny], terraform: "google_compute_instance.metrics" }
const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], terraform: "google_compute_instance.reports" }
const GlobalForwardingRuleApp: CloudLoadBalancing = { label: "google_compute_global_forwarding_rule.app", scope: "global", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], terraform: "google_compute_global_forwarding_rule.app" }
const GlobalForwardingRuleAppEntry: Role = { label: "google_compute_global_forwarding_rule.app (entry)", needs: 1 }
const ForwardingRuleAdmin: CloudLoadBalancing = { label: "google_compute_forwarding_rule.admin", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceAdmin], requires: [RegionBackendServiceAdmin], fulfils: [ForwardingRuleAdminEntry], terraform: "google_compute_forwarding_rule.admin" }
const ForwardingRuleAdminEntry: Role = { label: "google_compute_forwarding_rule.admin (entry)", needs: 1 }
const ForwardingRuleBatch: CloudLoadBalancing = { label: "google_compute_forwarding_rule.batch", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceBatch], passthrough: true, requires: [RegionBackendServiceBatch], fulfils: [ForwardingRuleBatchEntry], terraform: "google_compute_forwarding_rule.batch" }
const ForwardingRuleBatchEntry: Role = { label: "google_compute_forwarding_rule.batch (entry)", needs: 1 }
const FirewallAllowBatch: Firewall = { label: "google_compute_firewall.allow_batch", allows: [SubnetworkApp], terraform: "google_compute_firewall.allow_batch" }
const FirewallAllowFromBastion: Firewall = { label: "google_compute_firewall.allow_from_bastion", allows: [InstanceBastion], terraform: "google_compute_firewall.allow_from_bastion" }
const FirewallAllowGfe: Firewall = { label: "google_compute_firewall.allow_gfe", allows: [GlobalForwardingRuleApp], terraform: "google_compute_firewall.allow_gfe" }
const FirewallAllowIap: Firewall = { label: "google_compute_firewall.allow_iap", terraform: "google_compute_firewall.allow_iap" }
const FirewallAllowPartner: Firewall = { label: "google_compute_firewall.allow_partner", allows: [External198_51_100_0_24], terraform: "google_compute_firewall.allow_partner" }
const FirewallAllowProxyOnly: Firewall = { label: "google_compute_firewall.allow_proxy_only", allows: [ForwardingRuleAdmin], terraform: "google_compute_firewall.allow_proxy_only" }
const FirewallAllowReportsFromApp: Firewall = { label: "google_compute_firewall.allow_reports_from_app", allows: [InstanceAppA, InstanceAppB], terraform: "google_compute_firewall.allow_reports_from_app" }
const FirewallAllowSsh: Firewall = { label: "google_compute_firewall.allow_ssh", allowsAll: true, terraform: "google_compute_firewall.allow_ssh" }
const NetworkOpsImpliedDeny: Firewall = { label: "google_compute_network.ops (implied deny)" }
const External198_51_100_0_24: Component = { label: "198.51.100.0/24", type: "external", scope: "external", attaches: [Internet], compromisable: true }
// note: google_compute_firewall.allow_iap: 35.235.240.0/20 is the range of Identity-Aware Proxy TCP forwarding; the path through IAP is not modeled and nothing is allowed
// note: google_compute_firewall.allow_metrics: the rule is disabled and not enforced; it is not read
// note: google_compute_firewall.deny_blocklist: a deny rule is not read; every allow rule is counted as if no deny rule took precedence
// note: google_compute_network.ops: no rule of the state admits google_compute_instance.metrics, which is counted as refusing every connection; a rule made outside the state is not seen
// note: google_compute_firewall.allow_batch: it applies to the instances of google_compute_instance_template.batch, which are not in the state
// note: google_compute_global_forwarding_rule.app: it forwards to BackendServiceApp, BackendServiceReports, and which of them a request needs is not in the state; it requires all of them, so override it to require only those a service needs
```

(`InstanceAppB` は `InstanceAppA` と同じ形です。転送ルールの `requires` と入口のロール (`...Entry`)、最後の `// note:` は、侵害の道ではなく可用性のために P21 が足します ([terraform.md の入口と転送先](./terraform.md#入口と転送先))。)

[gsecure.intent.infra](../prototype/terraform/gsecure.intent.infra) は、マネージドグループのインスタンス `BatchA` を手で書き、`allow_batch` のメモに従って `guardedBy: [FirewallAllowBatch]` を付けます。5 つの検査の答えは次のとおりです。この節の規則で試作が書いたモデルを、S2a の実装に通して求めました。`passthrough` は S2a の実装にないので、内部 LB `batch` の `forwardsTo` を外して通しました。この例では LB とバックエンドが同じサブネットにあり、LB を通る接続は、元の発信元から直接つなぐ接続と発信元も経路も同じなので、答えは変わりません。

```text
resistsCompromise(SqlDatabaseInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}
resistsCompromise(InstanceReports, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}
resistsCompromise(BatchA, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion, InstanceReports}
resistsCompromise(InstanceMetrics, 0) from Internet: met  sets: (none)
resistsCompromise(SqlDatabaseInstanceCache, 0) from Internet: unmet  sets: {}
```

- **注文 DB には、1 台で届きます。** 踏み台は `allow_ssh` で全開で、外部 IP を持ちます。app はグローバル LB を通って届き (`allow_gfe` が LB を許す)、乗っ取れます。Cloud SQL には `guardedBy` がないので、ネットワークの中のどちらからも接続できます。
- **reports には、グローバル LB からは届きません。** URL マップは `/reports/*` を reports のバックエンドサービスに送りますが、`allow_gfe` の対象はタグ `app` だけです。取引先の範囲 (`allow_partner`) からは、reports が外部 IP を持たないので経路がありません。
- **`BatchA` には、踏み台だけでは届きません。** `allow_batch` は app のサブネットだけを許します。踏み台は内部 LB `batch` に接続できますが、LB は `passthrough` なので、batch に見えるのは踏み台のアドレスで、許されません。`keepsSource` で書くと、LB が付く app のサブネットを許す規則が LB を通る踏み台も許し、`{InstanceBastion}` と答えてしまいます。踏み台から reports を乗っ取れば、app のサブネットから届きます。
- **metrics には、何も乗っ取らずには届きません。** 対象の規則 `allow_metrics` は無効で、ネットワーク `ops` にはほかの規則がないので、暗黙の拒否だけが守ります。
- **公開 IP の Cloud SQL (`cache`) には、何も乗っ取らずに届きます (`{}`)。** `guardedBy` を書かないからです。承認済みネットワークと Cloud SQL Auth Proxy の認証は、この段では読みません。
- 警告は `External198_51_100_0_24` の `Unguarded` だけです。

**既存の出力:** GCP のリソースを持つ gshop と edge の生成に、2 つの転送ルールの `forwardsTo` と `passthrough`、インスタンスごとのメモ 3 行が加わります。gshop にはファイアウォール規則がないので、規則が分からないとみなし、`guardedBy` を書きません。

- `import.gshop.out` と `import.edge.out`: 試作 (`gfw_import.py`) の出力と 1 バイトも違わないこと。
- `samples/terraform-gcp/generated.infra` と `samples/terraform-edge/generated.infra`: 作り直し、同じ内容になること。2 つのサンプルのほかの出力 (`check`、`avail`、`cuts`、`impact`、`verify`、`paths`、`diagram`) と `drift.gcp.out`、`drift.edge.out` は 1 バイトも変えません。ファイアウォールはどの出力にも現れず、`drift` は `resistsCompromise` のないモデルではセキュリティを比べないからです。
- ほかの出力は 1 バイトも変えません。

## S2c: Cloudflare からの生成

<!-- constrained-by #s2a-aws-からの生成 -->
<!-- constrained-by #s2b-gcp-からの生成 -->
<!-- constrained-by ./cloudflare.md#c2-terraform-からの生成 -->

`infracle import terraform` は、Cloudflare のゾーンからオリジンへの中継と、Cloudflare の IP の範囲を許すオリジンの規則を、この文書の言語で書きます。言語には何も足しません。S1 の `forwardsTo` と、S2a、S2b の発信元の規則で書けます。`infracle drift` は、S2a と同じく `resistsCompromise` を持つモデルについてだけ比べます。

生成の規則は、試作 [cf_import.py](../prototype/terraform/cf_import.py) と、本物の `plan` から作った state で確かめました ([S2c の例](#s2c-の例))。生成と食い違いの検査は、`crates/infracle-cli/tests/terraform_cfsecure.rs` が確かめます ([段階](#段階))。

### Cloudflare の読み方

Cloudflare の文書 (2026-12-06 に取得) から、次のとおり読みます。

- **プロキシした要求は、Cloudflare のアドレスから届きます。** オリジンは "will stop receiving traffic from individual visitor IP addresses and instead receive traffic from Cloudflare IP addresses" ([Cloudflare IP addresses](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/))。オリジンのファイアウォールに見える発信元はゾーンです。そこで、ゾーンは `keepsSource` も `passthrough` も持たない、ふつうの中継にします。
- **Cloudflare の IP の範囲は、すべての利用者が使います。** 範囲は "shared by all proxied hostnames" です (同じページ)。Business と Enterprise は、ほかの利用者と分け合うアドレスを減らせるだけです ("reduce the number of Cloudflare IPs that their domain shares with other Cloudflare customer domains")。
- **Cloudflare の証明書による Authenticated Origin Pulls も、利用者を区別しません。** グローバルの設定は "only guarantees that a request is coming from the Cloudflare network" で、利用者の証明書を使うゾーン単位とホスト名単位の設定だけが "exclusive to your account" です ([Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/))。

最後の 2 つから、次のように推論します。文書がこのとおりに書いているわけではありません。**Cloudflare の範囲だけを許すオリジンにも、攻撃者は何も乗っ取らずに届きます。** 攻撃者は自分のゾーンを作り、そのレコードを標的のアドレスに向ければ、Cloudflare の範囲から要求を送れるからです。この文書の「分からないものは届く側に倒す」に従い、Cloudflare の範囲は `Internet` を許すと読みます。範囲を許すことに意味がないとは言いません。経路の分からない攻撃者を減らし、Cloudflare の WAF を通させます。ただし、この検査は WAF を読みません ([範囲に入れないもの](#範囲に入れないもの))。

`Internet` を許す読みには、届く側に倒しきれない所が残ります。`.from` でインターネット以外を起点にした攻撃者と、外向きの通信ができる内部の部品を乗っ取った攻撃者も、Cloudflare を通じて送れます。自分のゾーンの背後にある部品には、この攻撃者もゾーンを通って届くと数えます。ゾーンは `Internet` に付き、起点から経路で届けば中継するからです。数えないのは、自分のゾーンの背後にない部品に、ほかの利用者のゾーンを通って届く道です ([S2c の例](#s2c-の例) の `.from(SubnetworkApp)` の 2 行)。`allowsAll` と読めば数えられますが、インターネットから経路のない内部の部品まで、誰からでも接続できることになり、Cloudflare の範囲とは関係のない道を足してしまいます。

### S2c の生成

| state | 生成 |
|---|---|
| `cloudflare_zone` | ゾーンのコンポーネントの `forwardsTo` に、そのゾーンのロードバランサーとプロキシするレコードのロール (C2 が作るもの) を、ロードバランサー、レコードの順、それぞれ state の順に足す |
| `cloudflare_load_balancer` (`proxied` が真) | 上のとおり、ゾーンの `forwardsTo` に入る |
| `cloudflare_load_balancer` (`proxied` が真でない) | ゾーンの `forwardsTo` に入れない。ロールは C2 のまま作る (DNS の答えはゾーンに頼る)。`// note:` を残す (利用者はオリジンに直接接続する) |
| `cloudflare_dns_record` (プロキシしない) | 何も足さない。オリジンに直接接続できるかは、オリジンの `attaches` とファイアウォールで決まる |
| ロードバランサーかレコードのゾーンが state にない | 中継するゾーンの宣言がないので、`forwardsTo` を書かず、`// note:` を残す (Cloudflare を通る道は見えない)。C2 の参照の `// note:` とは別の文にする |

ゾーンのコンポーネントは `type: "cdn"` (組み込みの `BusinessProxy` と `EnterpriseProxy` も同じ) なので乗っ取りません。`guardedBy` も書きません。誰でもゾーンに要求を送れるからです。

**発信元の規則:** S2a の CIDR の規則 (AWS) と、S2b の `source_ranges` の規則 (GCP) の、`0.0.0.0/0` と `::/0` の次 (S2b では規則 1 の次) に、次の規則を足します。

- Cloudflare の IP の範囲に含まれる CIDR は、`allows` に `Internet` を足し、`// note:` を残します。外部の発信元は作りません。同じ `Firewall` がほかの CIDR で `allowsAll` になるときは、`allowsAll` のままで、`Internet` もメモも足しません。範囲より広い CIDR は、`Internet` を足したうえで、残りの規則も照らして和を取ります (S2b のプロキシ専用サブネットと同じ)。
- この規則で `Internet` を許すときは、生成が `Internet` のネットワークを書きます。S2c より前の生成は、インターネットに付く部品があるときだけ `Internet` を書きました (`build.rs` の `internet`)。S2c は、その条件にこの規則を加えます。
- 範囲は、[IPv4 の一覧](https://www.cloudflare.com/ips-v4) と [IPv6 の一覧](https://www.cloudflare.com/ips-v6) を 2026-12-06 に取得した次の 22 個です。範囲はめったに変わりませんが、変わったときは、この表とコードの表を同じ commit で直します。

```text
173.245.48.0/20  103.21.244.0/22  103.22.200.0/22  103.31.4.0/22  141.101.64.0/18
108.162.192.0/18  190.93.240.0/20  188.114.96.0/20  197.234.240.0/22  198.41.128.0/17
162.158.0.0/15  104.16.0.0/13  104.24.0.0/14  172.64.0.0/13  131.0.72.0/22
2400:cb00::/32  2606:4700::/32  2803:f800::/32  2405:b500::/32  2405:8100::/32
2a06:98c0::/29  2c0f:f248::/32
```

この規則がなければ、範囲ごとに外部の発信元 `External<CIDR>` (乗っ取れる取引先のサーバー) ができ、「Cloudflare の範囲の 1 台を乗っ取れば届く」と答えてしまいます。

**並び:** `forwardsTo` は `fulfils` と `terraform` の前に書きます (S2a と同じ)。`allows` は名前の順なので、`Internet` は外部の発信元の後ろに並びます。どの規則も参照しなくなった外部の発信元は書きません。範囲より広い CIDR の外部の発信元は残ります。S2c の `// note:` は、ほかの `// note:` のあと、`// not modeled:` の前に、ロードバランサーとレコード (state の順)、規則 (`Firewall` の state の順) の順で並べ、同じ文は 1 つにします。規則のメモは、範囲に含まれる CIDR をまとめて 1 つ、範囲より広い CIDR は 1 つずつです。AWS のグループでは、refresh の後の `ingress` と別のリソースの規則に同じ CIDR が 2 度現れますが、メモには 1 度だけ書きます。

**メモの文:** [cf_import.py](../prototype/terraform/cf_import.py) の文のとおりです。

### S2c の食い違いの検査

<!-- constrained-by #食い違いの検査 -->

S2a と同じく、モデルが `resistsCompromise` を 1 つでも持つときだけ比べます。

- ゾーンの `forwardsTo`。ロールは `terraform` のアドレスで比べます。state にないゾーンの宣言 (それ自身が `DriftMissing`) は比べません。
- ゾーンの `forwardsTo` は、state がもうロールを作らないもの (プロキシをやめたレコード、無効にしたロードバランサー。どちらも C2 の `DriftKind`) を、比べる前に除きます。S2b の `guardedBy` と同じく、1 つの書き換えに診断を 1 つにするためです。
- `allows` の要素の `Internet` は、state の側では生成の `Internet` (`Identity::Internet`)、モデルの側では名前が `Internet` で `terraform` のないネットワーク (`drift` が攻撃者の起点として探すもの) で比べます。今の `network_key` は `terraform` も `cidr` もないネットワークを `label` で比べるので、そのままでは一致しません。実装でこの対応を足します。

[cfsecure.tfstate.json](../prototype/terraform/cfsecure.tfstate.json) と、[S2c の例](#s2c-の例) のモデルで確かめる表です。

| state の書き換え | 診断 |
|---|---|
| `cloudflare_load_balancer.status` の `proxied` を真にする | `DriftMismatch` 1 つ (`CfZoneShop` の `forwardsTo`) |
| `cloudflare_load_balancer.www` の `proxied` を偽にする | `DriftMismatch` 1 つ (`CfZoneShop` の `forwardsTo`) |
| `cloudflare_dns_record.cms` の `proxied` を偽にする | C2 の `DriftKind` 1 つ。`CfZoneShop` の `forwardsTo` は、そのロールを除いて比べるので一致する |
| `cloudflare_load_balancer.www` の `enabled` を偽にする | C2 の `DriftKind` 1 つ。`forwardsTo` は同じく一致する |
| `google_compute_firewall.allow_cloudflare` の `source_ranges` を `["198.51.100.0/24"]` にする | `DriftMismatch` 1 つ (`FirewallAllowCloudflare` の `allows`) |
| `aws_security_group.cf_only` の `ingress` に `0.0.0.0/0` を足す | `DriftMismatch` 1 つ (`SecurityGroupCfOnly` の `allowsAll`) |
| `aws_vpc_security_group_ingress_rule.cf_wide` を消し、グループの `ingress` からも消す (refresh の後) | `DriftMismatch` 1 つ (`SecurityGroupCfOnly` の `allows`、`External104_16_0_0_12` がなくなる) |
| `cloudflare_zone.shop` を消す (ロードバランサーとレコードは `zone_id` を持ったまま) | `DriftMissing` 1 つ。`forwardsTo` は比べない |
| モデルから `resistsCompromise` を除き、上のどれかをする | C2 の診断と、消したリソースの `DriftMissing` のほかは診断なし |

この表の診断の数は設計です。実装の段で、書き換えごとにテストで確かめます。

### S2c の例

<!-- constrained-by #s2c-の生成 -->

[cfsecure.tf](../prototype/terraform/cfsecure.tf) は、[gsecure.tf](../prototype/terraform/gsecure.tf) の GCP の構成の前に Cloudflare を置き、小さな AWS の構成を足します。

- **AWS の CMS サーバー (`aws_instance.cms`):** 公開アドレスを持ち、グループ `cf_only` は Cloudflare の 2 つの IPv4 の範囲と 1 つの IPv6 の範囲だけを許します。別の規則 `cf_wide` は `104.16.0.0/12` を許します。Cloudflare の `104.16.0.0/13` と `104.24.0.0/14` を含み、さらに広い CIDR です。
- **GCP のポータル (`google_compute_instance.portal`):** `gsecure` のネットワーク `shop` にあり、外部アドレスを持ちます。規則 `allow_cloudflare` は Cloudflare の 2 つの範囲だけを許します。Cloudflare のどのレコードもポータルを指しません。
- **Cloudflare:** プロキシするロードバランサー `www` (オリジンは GCP のグローバル LB)、プロキシしないロードバランサー `status` とプロキシするレコード `cms` (どちらもオリジンは CMS サーバー)、プロキシしない MX レコード `mail` です。

provider (aws 6.75.0、google 7.46.2、cloudflare 5.30.0) で認証なしに取った本物の `plan` を、[make_cfsecure_state.py](../prototype/terraform/make_cfsecure_state.py) が `gsecure.tfstate.json` とつないで、apply と refresh の後の state ([cfsecure.tfstate.json](../prototype/terraform/cfsecure.tfstate.json)) にします。期待する出力の全体は [cfsecure.expected.infra](../prototype/terraform/cfsecure.expected.infra) で、今の生成の出力に試作を通したものです。変わるのは次の部分です。

```ts
const CfZoneShop: BusinessProxy = { label: "cloudflare_zone.shop", scope: "global", attaches: [Internet], forwardsTo: [CfLoadBalancerWww, CfDnsRecordCms], fulfils: [CfZoneShopEdge], terraform: "cloudflare_zone.shop" }
const SecurityGroupCfOnly: Firewall = { label: "aws_security_group.cf_only", allows: [External104_16_0_0_12, Internet], terraform: "aws_security_group.cf_only" }
const FirewallAllowCloudflare: Firewall = { label: "google_compute_firewall.allow_cloudflare", allows: [Internet], terraform: "google_compute_firewall.allow_cloudflare" }
const External104_16_0_0_12: Component = { label: "104.16.0.0/12", type: "external", scope: "external", attaches: [Internet], compromisable: true }
// note: cloudflare_load_balancer.status: the load balancer is not proxied; clients connect to its origins directly, not through cloudflare_zone.shop
// note: aws_security_group.cf_only: 103.21.244.0/22, 173.245.48.0/20, 2606:4700::/32 are within the IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet
// note: aws_security_group.cf_only: 104.16.0.0/12 holds IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet as well as what it holds besides
// note: google_compute_firewall.allow_cloudflare: 162.158.0.0/15, 172.64.0.0/13 are within the IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet
```

S2c より前の生成は、5 つの範囲をそれぞれ外部の発信元 (`External173_245_48_0_20` など) にします。S2c はそれを書かず、`Internet` を許します。

[cfsecure.intent.infra](../prototype/terraform/cfsecure.intent.infra) は、`gsecure.intent.infra` と同じ `BatchA` を手で書き、5 つの検査を持ちます。期待する出力を `b75ced8` の `infracle compromise` に通した答えです。比べるために、ゾーンの `forwardsTo` を消したもの、2 つの規則の `Internet` を `CfZoneShop` に替えた読み (自分のゾーンだけが送れる)、S2c より前の生成の出力も通しました。

| 検査 | S2c | S2c から `forwardsTo` を消す | 自分のゾーンだけ | S2c より前の生成 |
|---|---|---|---|---|
| `resistsCompromise(SqlDatabaseInstanceOrders, 1)` | unmet {InstanceAppA}, {InstanceAppB}, {InstanceBastion}, {InstancePortal} | 左と同じ | unmet {InstanceAppA}, {InstanceAppB}, {InstanceBastion} | unmet 左の 3 つと、{External162_158_0_0_15, InstancePortal}, {External172_64_0_0_13, InstancePortal} |
| `resistsCompromise(InstanceCms, 0)` | unmet {} | unmet {} | unmet {} | met (最小集合は 4 つの `External`) |
| `resistsCompromise(InstancePortal, 0)` | unmet {} | unmet {} | met | met |
| `resistsCompromise(InstanceCms, 0).from(SubnetworkApp)` | unmet {} | met | unmet {} | met |
| `resistsCompromise(InstancePortal, 0).from(SubnetworkApp)` | met | met | met | met |

- **CMS には、何も乗っ取らずに届きます。** ゾーンはプロキシするレコード `cms` に中継し、グループは Cloudflare の範囲を許すからです。S2c より前の生成は、範囲を乗っ取れる外部の発信元と読み、「外部の 1 台を乗っ取らないと届かない」(`met`) と答えます。これが S2c の直す誤りです。プロキシしない `status` はゾーンの `forwardsTo` に入りませんが、答えは変わりません。
- **ポータルにも、何も乗っ取らずに届きます。** Cloudflare のどのレコードもポータルを指しませんが、ほかの利用者のゾーンから Cloudflare の範囲で送れるからです。自分のゾーンだけと読むと `met` で、踏み台を乗っ取れば届く ({InstanceBastion}) だけです。
- **内部の攻撃者には、ゾーンの中継が効きます。** app のサブネットにいる攻撃者は、インターネットに出てゾーンに要求を送れ、ゾーンが CMS に中継します (`{}`)。`forwardsTo` がなければ、この道は見えず `met` です。一方、ポータルには、ほかの利用者のゾーンを通る道を数えないので `met` です ([Cloudflare の読み方](#cloudflare-の読み方) の限界)。
- **注文 DB には、ポータルからも 1 台で届きます。** ポータルは `shop` のネットワークにあり、Cloud SQL には `guardedBy` がありません。
- 警告は、`External104_16_0_0_12` と `External198_51_100_0_24` の `Unguarded` と、`SqlDatabaseInstanceCache` の `OrphanComponent` です。

**既存の出力:** 試作を、S2c より前の生成の出力と、`shop`、`secure`、`gshop`、`gsecure`、`hybrid`、`edge` の state に通しました。変わるのは edge だけで、`CfZoneShop` に `forwardsTo: [CfLoadBalancerWww, CfDnsRecordApi]` が加わります。`samples/terraform-edge/generated.infra` にこの行を手で足し、`check`、`avail`、`cuts`、`impact`、`verify` を両方の基底で、`paths` と `diagram` (3 つの見え方) を走らせると、出力も終了コードも足す前と同じでした (`b75ced8`)。ゾーンが自分のエッジを `fulfils` し、そのエッジを `requires` するロールへ中継しても、診断は出ません。実装のあと `scripts/snap.sh` で `b75ced8` と全出力を比べると、変わったのは `import.edge.out` のこの 1 行だけで、`drift.edge.out` も edge のサンプルの出力も同じでした。edge の生成のテストは、`scripts/gen-oracle.sh` が `cf_import.py` で作る oracle (`crates/infracle-cli/tests/oracle/terraform/edge.cf_import.txt`) と照らします。

## S3: メッセージを通る道

<!-- constrained-by #接続できる条件 -->
<!-- constrained-by #部品の役割 -->

### S3 の問い

API サーバーがキューにジョブを入れ、worker がそれを取り出して処理する構成では、攻撃者は API を乗っ取れば、悪意のあるメッセージで worker を乗っ取れます。worker が受信の規則を何も持たなくても届きます。S2 までの検査は接続だけを読むので、この道が見えません。S3 は、キューやトピックのような**チャネル**を通る道を加えます。

### S3 の言語への追加

| 追加 | 付く先 | 値 | 意味 |
|---|---|---|---|
| 項目 `deliversTo` | `Component` | `Role` の並び | この部品はチャネルで、入ったメッセージをロールのメンバーに配る |
| 項目 `senders` | `Component` (チャネル) | `Component`、`Role` の並び | メッセージを入れてよい部品。ロールなら、そのメンバー |
| 項目 `sendersAll` | `Component` (チャネル) | 真偽 | 真なら、誰でもメッセージを入れられる。キューのポリシーが `Principal "*"` を許す場合 |

```text
const Jobs: Component = { label: "ジョブのキュー", type: "queue", senders: [ApiRole], deliversTo: [Workers] }
```

### チャネルの規則

**チャネルに入れられるかどうかは、権限だけで決めます。** 経路とファイアウォールは読みません。送る側はクラウドの API に認証情報で送り、受け手は自分で取りに行く (または、クラウドのサービスが受け手に押す) からです。

- **送れる者:** `sendersAll` が真なら、攻撃者の起点と、乗っ取った部品のすべて。そうでなければ、乗っ取った部品のうち、`senders` に名があるか、`senders` のロールのメンバーであるもの。攻撃者は、起点からは認証情報を持たないので、`sendersAll` のときだけ送れます。
- **中継は送りません。** ロードバランサーなどの中継は要求を運ぶだけで、チャネルの認証情報を持たないからです。中継が乗っ取れる部品なら、乗っ取ったあとは乗っ取った部品として送れます。
- **配られる者:** チャネルに入れられると、`deliversTo` のメンバーのすべてにメッセージが届きます。受け手の経路とファイアウォールは読みません。受け手が乗っ取れる部品なら、1 回の侵害で乗っ取れます。受け手がまたチャネルなら、メッセージはそこから先にも配られます (トピック → キュー → worker)。それ以外の受け手は、標的にだけなります。
- **標的としてのチャネル:** `resistsCompromise(Jobs, n)` は、攻撃者が n 個以下の乗っ取りでキューにメッセージを入れられないことを確かめます。
- **書いていない権限:** `senders` も `sendersAll` もないチャネルは、誰でも入れられるとみなし、警告 `UnrestrictedChannel` を出します。`guardedBy` のない部品と同じく、分からない制限を数えない規則です。
- **単調さ:** 部品を余分に乗っ取っても、送れる者は減りません。足場の閉包は、乗っ取ってよい部品の集合について単調のままです。最小侵害集合を大きさの順に数える計算 ([計算](#計算)) は、この性質に頼ります。

### S3 の診断

| 診断 | 重さ | 条件 |
|---|---|---|
| `UnrestrictedChannel` | 警告 | `deliversTo` を持ち、`senders` も `sendersAll` もない部品。誰でも入れられるとみなしたことを知らせる |
| `WrongKind` | エラー | `deliversTo` にロールでないもの、`senders` に部品とロールのどちらでもないもの |
| `InvalidClause` | エラー | `senders` と `sendersAll: true` を両方書いた。`deliversTo` のない部品に `senders` か `sendersAll` を書いた。チャネルが `forwardsTo` か `guardedBy` も持つ (チャネルへは接続ではなく権限で入るので、ファイアウォールは読まれない) |

### S3 の例

[試作](../prototype/compromise_proto.py) の変形で確かめた値です。サンプルの `shop` に、受信を何も許さない worker 2 台 (`W1`、`W2`、ロール `Workers`) と、キュー `Queue` を足します。

| 変形 | 標的 | 最小侵害集合 |
|---|---|---|
| `senders: [AppRole]`、`deliversTo: [Workers]` | `Workers` | `{AppA}`、`{AppC}` |
| 同じ | `Queue` | `{AppA}`、`{AppC}` |
| `senders: [AppA]` | `Workers` | `{AppA}` |
| `sendersAll: true` | `Workers` | `{}` |
| `senders: []` | `Workers` | なし |
| `senders: [Alb]` (中継だけ) | `Workers` | なし |
| トピック (`senders: [AppRole]`) → キュー (`senders: []`) → `Workers` | `Workers` | `{AppA}`、`{AppC}` |
| さらに `Workers` が結果のキューに送り、それを読む `Audit2` | `Audit2` | `{AppA, W1}`、`{AppA, W2}`、`{AppC, W1}`、`{AppC, W2}` |

試作は、集合を数え上げる方法と単純道を数え上げる方法の 2 つで同じ答えを出します。既存の照合出力 (`compromise.txt`、`compromise-office.txt`) は変わりません。

### S3 の段階

1. **S3a:** 言語への追加、計算、診断。手で書いたモデルで動かします。
2. **S3b:** AWS の生成。SQS のキュー、SNS のトピックとそのサブスクリプション、Lambda のイベントソースマッピングを `deliversTo` に、IAM のポリシーで `sqs:SendMessage` と `sns:Publish` を許されたロールの部品を `senders` に、`Principal "*"` のキューのポリシーを `sendersAll` に写します。ポリシーの対象がワイルドカードなどで決めきれないときは、送れる側に倒し、メモを残します。設計は [S3b: AWS からの生成](#s3b-aws-からの生成) です。
3. **S3c:** GCP の生成。Pub/Sub のトピックとサブスクリプション、Cloud Run のサービスと関数、発行と受信を含むロールの付与。設計は [S3c: GCP からの生成](#s3c-gcp-からの生成) です。

S3 が読む権限は、チャネルにメッセージを入れる権限だけです。ほかの認証情報と権限 (IAM のロールで DB やストレージに入ること) は、これまでどおり[後の段](#段階)で扱います。

## S3b: AWS からの生成

<!-- constrained-by #s3-メッセージを通る道 -->
<!-- constrained-by #s2a-aws-からの生成 -->

`infracle import terraform` は、SQS のキュー、SNS のトピック、Lambda の関数と、送ってよい部品を決める IAM のポリシーを、S3 の言語で書きます。言語には何も足しません。S3a の計算には 1 つ足します ([S3a への追加](#s3a-への追加))。`infracle drift` は、S2a と同じく `resistsCompromise` を持つモデルについてだけ比べます。

生成の規則は、試作 [q_import.py](../prototype/terraform/q_import.py) と、本物の `plan` から作った state で確かめました ([S3b の例](#s3b-の例))。生成と食い違いの検査は [terraform_qsecure.rs](../crates/infracle-cli/tests/terraform_qsecure.rs) が確かめます。

### AWS の権限の読み方

<!-- constrained-by #チャネルの規則 -->

S3 の規則どおり、チャネルに入れられるかは権限だけで決めます。部品が送れるのは、次の 2 つのどちらかを満たし、拒否されていないときです。同じアカウントの中では、アイデンティティのポリシーとリソースのポリシーのどちらか一方の許可で足ります。

- **部品が引き受けるロールのポリシーが許す。** インスタンスはインスタンスプロファイルのロール、Lambda の関数は `role` のロールを引き受けます。ロールのポリシーは、インラインのもの (`aws_iam_role_policy` と、refresh がロールに書く `inline_policy`) と、付けたもの (`aws_iam_role_policy_attachment` と `managed_policy_arns`) の和です。refresh がロールに書く値を前提にしないため、両方を読みます。
- **チャネルのリソースのポリシーが、その部品のロールを名指しで許す。** キューのポリシーは `aws_sqs_queue_policy` とキュー自身の `policy`、トピックのポリシーは `aws_sns_topic_policy` とトピック自身の `policy` の和です。

送る操作は、キューが `sqs:SendMessage`、トピックが `sns:Publish` です。文の照合は次のとおりです。

- `Action` と `NotAction` は大文字と小文字を区別せず、`*` と `?` を当てます (`sqs:Send*`、トピックの既定のポリシーの `SNS:Publish`)。`Resource` と `NotResource` は区別して当てます (ARN の前方一致 `arn:aws:sqs:...:result*`)。
- 同じ部品について、ロールのポリシーに当たる `Deny` が 1 つでもあれば送れません。リソースのポリシーの `Deny` は読みません (届く側に倒す)。
- **条件 (`Condition`) は読みません。** アイデンティティのポリシーの条件付きの `Allow` は、許すと読みます。条件付きの `Deny` は、拒否しないと読みます。どちらも `// note:` を残します。届く側に倒す規則です。

**中身の分からない管理ポリシー:** AWS 管理ポリシーの中身は state にありません。中身の分からないポリシーを「すべての送信を許す」と読むと、Lambda にほぼ必ず付く `AWSLambdaSQSQueueExecutionRole` のために、どの関数もすべてのチャネルの送り手になります ([S3b の例](#s3b-の例) の「管理ポリシーの表なし」)。そこで、よく使う 5 つの管理ポリシーは、送信に関わる文をコードの表に持ちます。表は [AWS Managed Policy Reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/) の各ページを 2026-12-06 に読んで作りました。

| 管理ポリシー | 送信に関わる文 |
|---|---|
| `AWSLambdaSQSQueueExecutionRole` (v1) | なし (受信、削除、属性の取得、ログ) |
| `AWSLambdaBasicExecutionRole` (v1) | なし (ログ) |
| `AWSLambdaVPCAccessExecutionRole` (v3) | なし (ログ、ネットワークインターフェース) |
| `AmazonSQSFullAccess` (v1) | `sqs:*` を `*` に許す |
| `AmazonSNSFullAccess` (v2) | `sns:*` を `*` に許す |

表にない管理ポリシーは、すべての送信を許すと読み、`// note:` を残します。顧客管理のポリシー (`aws_iam_policy`) は state の中身を読みます。

**リソースのポリシーのプリンシパル:**

| プリンシパル | 読み |
|---|---|
| `"*"` か `{"AWS": "*"}`、条件なし | `sendersAll: true` |
| `"*"`、条件のキーがすべて `aws:SourceArn`、`aws:SourceAccount`、`aws:SourceOrgID`、`aws:SourceOrgPaths`、`aws:SourceOwner` のどれか | 何も足さない。サービスがリソースの代わりに送る場合に限る条件で、その道はサブスクリプションとして読む (推論) |
| `"*"`、ほかの条件 | `sendersAll: true`。`// note:` を残す (条件を読まない) |
| 同じアカウントのロールの ARN | そのロールを引き受ける部品を `senders` に足す |
| 同じアカウントの root | 何も足さない (アイデンティティのポリシーに任せる) |
| 別のアカウント (root かその中の ARN) | アカウントごとに外部の部品 `Account<ID>` を作り、`senders` に足す。`// note:` を残す |
| サービス (`Service`) | 何も足さない (サブスクリプションとして読む) |

「サービスに限る条件」の読みは推論です。[confused deputy の文書](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html) は、これらのキーを、サービスのプリンシパルがリソースの代わりに操作するときに絞る条件として挙げています。`aws:SourceOwner` は SNS の古いキーです ([SNS の文書](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html))。トピックの既定のポリシー ([AWS CLI の `get-topic-attributes` の例](https://docs.aws.amazon.com/cli/latest/reference/sns/get-topic-attributes.html) の形) は `{"AWS": "*"}` に `AWS:SourceOwner` の条件を付けたものなので、この規則がなければ、すべてのトピックが `sendersAll` になります ([S3b の例](#s3b-の例) の「`"*"` の条件を読まない」)。

**別のアカウントを外部の部品にする理由:** 別のアカウントの誰かが送れることは、S2a の外部の発信元 (`External<CIDR>`) と同じく、攻撃者が乗っ取れる外の部品として数えます。`sendersAll` と読むと「誰でも送れる」になり、取引先のアカウントを 1 つ乗っ取る必要を数えません。ただし、`sendersAll` と読むチャネルでは、別のアカウントの部品は作りません。誰でも送れるので、乗っ取る部品を足しても答えは変わらないからです (S2c の `allowsAll` のグループが Cloudflare の範囲から外部の発信元を作らないのと同じです)。

**受け手:** キューの受け手は、Lambda のイベントソースマッピングの関数です。トピックの受け手は、サブスクリプションのうち、プロトコルが `sqs` と `lambda` で、先が state のキューか関数のものです。ほかのサブスクリプション (`https`、`email` など) は state の外に配るので、`// note:` だけを残します。

**限界:**

- キューをポーリングで読む部品 (インスタンス、コンテナ) は、state から見えません。IAM の `sqs:ReceiveMessage` を受け手と読むと、`AWSLambdaSQSQueueExecutionRole` が `*` に受信を許すので、その関数がすべてのキューの受け手になります ([S3b の例](#s3b-の例) の「受信の権限も受け手と読む」)。そう読まず、受け手のないキューには `// note:` を残します。手で書く側は、受け手をモデルに足せます。
- 受け手のないキュー (`deliversTo: []`) は、S3a の規則でチャネルではないので、標的にすると `not decided (the target attaches to no network)` です。受け手のない空のロールを書けば判定できますが、ロールの `needs` は 1 以上なので `RoleUnderfilled` になります。
- 権限の境界 (permissions boundary)、SCP、セッションポリシー、`sts:AssumeRole` の連鎖、KMS の鍵のポリシーは読みません。どれも送れる者を減らす側か、別の段の認証情報の話です。
- どの部品も引き受けないロールが送れるときは、`// note:` だけを残します (CI など、state の外の誰かが引き受ける)。
- サービスが送る道は、SNS のサブスクリプションだけを読みます。S3 のイベント通知、EventBridge の規則、Lambda の非同期呼び出しの送り先 (destination)、キューのデッドレターキュー (redrive) は読みません。届かない側の限界です。`aws:SourceArn` の条件付きの `"*"` は、指すリソースが state にあってもなくても、送れる者に数えません。そのリソースから送る道は、この限界に入ります。
- 無効なイベントソースマッピング (`enabled` が偽) は、受け手に数えず、`// note:` を残します。C2 が無効なロードバランサーをロールにしないのと同じです。

### S3b の生成

| state | 生成 |
|---|---|
| `aws_sqs_queue`、`aws_sns_topic` | `Component`。`type` は `"queue"` と `"topic"`、`in` は ARN のリージョン。`senders` (名前の順) か `sendersAll: true`、`deliversTo`、トピックの受け手なら `fulfils`、`terraform` の順に書く |
| 受け手のあるチャネル | 受け手のロール `<チャネルの名前>Readers` (`label` は `"<アドレス> (readers)"`、`needs: 1`、`terraform` なし)。C2 のゾーンの `Edge` と同じ形。チャネルの `deliversTo` はこのロール 1 つ、受け手は `fulfils` で入る |
| 受け手のないキュー | `deliversTo: []` と `// note:` |
| `aws_lambda_function` | 組み込みの `Lambda`。`in` は ARN のリージョン。`vpc_config` があれば、`attaches` にそのサブネット (並びのまま)、`guardedBy` にそのグループ (名前の順) |
| 別のアカウント | `const Account<ID>: Component = { label: "arn:aws:iam::<ID>:root", type: "external", scope: "external", attaches: [Internet], compromisable: true }`。S2a の外部の発信元と同じ形 |
| `aws_iam_*`、`aws_sqs_queue_policy`、`aws_sns_topic_policy`、`aws_sns_topic_subscription`、`aws_lambda_event_source_mapping` | 宣言にはせず、上の読みに使う。`// not modeled:` から外す |

**ほかに何もない state:** キュー、トピック、関数、IAM だけの state でも書けるよう、S3b は次を書きます。

- チャネルと関数の ARN のリージョンを、ほかのリージョンと同じく宣言します (`const ApNortheast1: Region = { label: "ap-northeast-1" }`)。
- 別のアカウントの部品があれば、`Internet` を宣言します (S2c の規則と同じ。インターネットに付く部品がなくても書く)。
- 関数があれば、`aws` の import に `Lambda` を足します。import の行がなければ、`import { Lambda } from "aws"` を書きます。
- `vpc_config` のサブネットが state にないときは、`attaches` から除き、既存の参照の `// note:` (`vpc_config.subnet_ids <ID> is not in the state`) を残します。グループが 1 つでも state にないときは、S2a と同じく `guardedBy` を書かず、S2a の文の `// note:` を残します。

**並び:** チャネル (state の順)、受け手のロール (チャネルの順)、関数 (state の順)、別のアカウント (ID の順) を、ほかの宣言のあとに書きます。S3b の `// note:` は、ほかの `// note:` のあと、`// not modeled:` の前に、名指すリソースの state の順に並べ、別のアカウントのメモを最後にします。

**メモの文:** [q_import.py](../prototype/terraform/q_import.py) の文のとおりです。

### S3a への追加

<!-- constrained-by #s3a-で解釈した点 -->

S3a は、標的のメンバーがどれも網に付かず (`attaches` が空)、チャネルでもないとき、`not decided (the target attaches to no network)` にします。S3b では、VPC の外の Lambda がこれに当たります。網に付かず、メッセージでだけ届く部品です。

そこで、標的のメンバーが**どれかのチャネルの `deliversTo` のロールのメンバー**であるときも、この理由で `not decided` にしません。配られた受け手は乗っ取れるので、判定できます。試作の `compromise_proto.py` はこの `not decided` を持たない (Rust の解釈) ので、試作の変更はありません。

一時的に当てて確かめました。`scripts/snap.sh` の既存の 1228 個の出力は 1 バイトも変わらず、全テストが通ります。変わるのは、[S3b の例](#s3b-の例) の網に付かない 5 つの関数の判定だけです。

### S3b の食い違いの検査

<!-- constrained-by #食い違いの検査 -->

S2a と同じく、モデルが `resistsCompromise` を 1 つでも持つときだけ比べます。

- チャネルの `senders` と `sendersAll`。部品は `terraform` のアドレス、別のアカウントは `label` で比べます。
- チャネルの `deliversTo` は、受け手のロールのメンバーのアドレスの集合で比べます。受け手のロール自身と、メンバーの `fulfils` は別に比べません。1 つの書き換えに診断を 1 つにするためです。
- 関数の `attaches` と `guardedBy` は、インスタンスと同じく既存の比べ方で比べます。
- state にない部品 (それ自身が `DriftMissing`) は、`senders` と受け手から除いて比べます (S2c と同じ)。

[qsecure.tfstate.json](../prototype/terraform/qsecure.tfstate.json) と、[S3b の例](#s3b-の例) のモデルで確かめる表です。

| state の書き換え | 診断 |
|---|---|
| `aws_iam_role_policy.app_send` を消し、ロールの `inline_policy` からも消す | `DriftMismatch` 1 つ (`SqsQueueJobs` の `senders`) |
| `aws_instance.app["a"]` の `iam_instance_profile` を空にする | `DriftMismatch` 1 つ (`SqsQueueJobs` の `senders`) |
| `aws_sqs_queue_policy.open` を消し、キューの `policy` を空にする | `DriftMismatch` 1 つ (`SqsQueueOpen` の `sendersAll`) |
| `aws_lambda_event_source_mapping.worker_jobs` を消す | `DriftMismatch` 1 つ (`SqsQueueJobs` の `deliversTo`) |
| トピック `orders` からキュー `jobs` へのサブスクリプションを足す | `DriftMismatch` 1 つ (`SnsTopicOrders` の `deliversTo`) |
| `aws_lambda_function.worker` を消す | `DriftMissing` 1 つ。`jobs` の受け手と `results` の `senders` は、それを除いて比べる |
| モデルから `resistsCompromise` を除き、上のどれかをする | 消したリソースの `DriftMissing` のほかは診断なし |

この表の診断の数は、実装で確かめました。テストは `crates/infracle-cli/tests/terraform_qsecure.rs` の `every_row_of_the_drift_table_gives_one_finding` と `without_resists_compromise_only_a_removed_resource_is_found` です。

### S3b の例

[qsecure.tf](../prototype/terraform/qsecure.tf) は、[secure.tf](../prototype/terraform/secure.tf) の横に、キュー 6 つ、トピック 1 つ、関数 6 つと IAM を足した構成です。provider (aws 6.75.0) で認証なしに取った本物の `plan` を、[make_qsecure_state.py](../prototype/terraform/make_qsecure_state.py) が apply と refresh の後の state ([qsecure.tfstate.json](../prototype/terraform/qsecure.tfstate.json)) にし、`secure` の state とつなぎます。新しいリソースの ARN は、ポリシーの `Resource` と照らせるよう本物の形 (アカウント `111122223333`) です。`secure` の state は、app、batch、reports の 3 つのインスタンスにインスタンスプロファイルを付けることだけを変えました。ネットワークは変わりません。

- **ALB → app → `jobs` → `worker`:** app のロールが `jobs` に送れ、VPC の中の `worker` が読みます。`worker` は `sqs:Send*` で `result*` に送れます。
- **パートナー → batch → `orders` → `audit`、`notifier`、https:** batch のロールは顧客管理のポリシーで `orders` に発行できます。`audit` のポリシーは `"*"` に `aws:SourceArn` の条件を付けたもの、`notifier` は VPC の外の関数で `results` に送れます。
- **reports:** `sqs:*` を `*` に許し、`jobs` への送信だけを `Deny` します。
- **`open`:** 条件のない `{"AWS": "*"}`。読み手は `intake`。
- **`partner_in`:** 別のアカウント `444455556666` の root が送れます。読み手は `partner_sync`。
- **`orphan`:** ポリシーも受け手もありません。
- **`reporter`:** 表にない管理ポリシー (`CloudWatchLambdaInsightsExecutionRolePolicy`) を付けています。
- **`ci`:** どの部品も引き受けないロールで、`AmazonSQSFullAccess` と `orders` への発行を持ちます。

期待する出力は [qsecure.expected.infra](../prototype/terraform/qsecure.expected.infra) です。生成する部分は次のとおりです (一部)。

```text
const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch, LambdaFunctionReporter], deliversTo: [SnsTopicOrdersReaders], terraform: "aws_sns_topic.orders" }
const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionReporter], deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], terraform: "aws_sqs_queue.audit" }
const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, LambdaFunctionReporter], deliversTo: [SqsQueueJobsReaders], terraform: "aws_sqs_queue.jobs" }
const SqsQueueOpen: Component = { label: "aws_sqs_queue.open", type: "queue", in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueOpenReaders], terraform: "aws_sqs_queue.open" }
const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports, LambdaFunctionReporter], deliversTo: [SqsQueuePartnerInReaders], terraform: "aws_sqs_queue.partner_in" }
const SqsQueueJobsReaders: Role = { label: "aws_sqs_queue.jobs (readers)", needs: 1 }
const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], terraform: "aws_lambda_function.worker" }
const LambdaFunctionNotifier: Lambda = { label: "aws_lambda_function.notifier", in: ApNortheast1, fulfils: [SnsTopicOrdersReaders], terraform: "aws_lambda_function.notifier" }
const Account444455556666: Component = { label: "arn:aws:iam::444455556666:root", type: "external", scope: "external", attaches: [Internet], compromisable: true }
```

[qsecure.intent.infra](../prototype/terraform/qsecure.intent.infra) は、`secure` の 3 つの検査と、関数とキューへの 7 つの検査を持ちます。期待する出力を、[S3a への追加](#s3a-への追加) を一時的に当てた `infracle compromise` (`1fabc35`) に通した答えです。比べるために、次の 4 つも通しました。

- S3a のままの `compromise` (追加を当てない)
- 管理ポリシーの表を持たず、AWS 管理ポリシーをすべて「すべての送信を許す」と読んだもの
- `"*"` の条件を読まず、どれも `sendersAll` と読んだもの
- IAM の `sqs:ReceiveMessage` を持つ部品も受け手と読んだもの

集合は大きさ 2 以下のものを書き、残りは数だけ書きます。`App` は `InstanceAppA` か `InstanceAppC` のどちらか、`Partner` は `External198_51_100_0_24`、ほかは宣言の名前の `Instance` と `LambdaFunction` を除いたものです。最後の列は、表の `AWSLambdaSQSQueueExecutionRole` に受信の文を足し、受け手になるインスタンスの行にも `fulfils` を書いて取りました。S3b の列の多くの集合に `Reporter` が入るのは、`reporter` に表にない管理ポリシーを付けたため (すべての送信を許すと読む) です。

| 検査 | S3b | S3a のまま | 管理ポリシーの表なし | `"*"` の条件を読まない | 受信の権限も受け手と読む |
|---|---|---|---|---|---|
| `DbInstanceOrders, 1` | unmet {App} | 同じ | 同じ | 同じ | unmet {App}、{Reports} |
| `DbInstanceOrders, 1` `.from(Cidr192_168_0_0_16)` | met | 同じ | 同じ | 同じ | unmet {Reports}、{App, Worker} |
| `InstanceBatch, 1` | unmet {Partner} | 同じ | 同じ | 同じ | 同じ |
| `LambdaFunctionWorker, 1` | unmet {App} | 同じ | 同じ | unmet {App} と {Notifier, Reporter} | unmet {} |
| `LambdaFunctionReporter, 1` | met {App, Reports}、{App, Worker} ほか大きさ 3 が 2 つ | not decided | S3b と同じ | unmet {Notifier} | unmet {} |
| `LambdaFunctionAuditor, 1` | met {Partner, Batch}、{App, Reports} ほか 2 つ | not decided | met、大きさ 2 に {App, Worker} が加わる | unmet {} | unmet {Reports}、{Reporter}、{Partner, Batch} |
| `LambdaFunctionNotifier, 1` | met {Partner, Batch} ほか大きさ 3 が 4 つ | not decided | met、{App, Worker} が加わる | unmet {} | unmet {Reporter}、{Partner, Batch} |
| `LambdaFunctionIntake, 0` | unmet {} | not decided | unmet {} | unmet {} | unmet {} |
| `LambdaFunctionPartnerSync, 0` | met {Account444455556666} ほか 5 つ | not decided | met、{App, Worker} が加わる | met、{Notifier, Reporter} が加わる | met {Account444455556666}、{Reports}、{Reporter} |
| `SqsQueueOrphan, 1` | not decided | not decided | not decided | not decided | unmet {Reports}、{Reporter} |

- **API を 1 台乗っ取れば、worker の関数に届きます。** worker は受信の規則を何も持ちませんが、`jobs` から配られます。S2a までの生成は関数もキューも書かない (`// not modeled:`) ので、この道は見えませんでした。
- **誰でも入れられる `open` の読み手には、何も乗っ取らずに届きます** (`{}`)。オンプレミスからの検査が `met` になるのも、このキューのためです。S2a のサンプルでは、起点からどの部品にも接続できないので `not decided (the origin reaches no component)` でした。S3a の規則では、起点から入れられるチャネルがあれば判定します。
- **別のアカウントの 1 つを乗っ取れば、`partner_sync` に届きます** ({Account444455556666})。
- **網に付かない関数を足場にする道も数えます。** パートナーと batch を乗っ取ると、トピックから `notifier` に配られ、`notifier` を乗っ取れば `results` に送れて `reporter` に届きます ({Partner, Batch, Notifier})。[S3a への追加](#s3a-への追加) がなければ、網に付かない 5 つの関数は判定されません。
- **表のない読みと条件を読まない読みは、答えを広げすぎます。** 表がなければ、`worker` の実行ロールの管理ポリシーのために、`worker` がすべてのチャネルに送れることになります。条件を読まなければ、トピックの既定のポリシーと `audit` のポリシーが `sendersAll` になり、`notifier` と `auditor` に何も乗っ取らずに届くと答えます。受信の権限を受け手と読めば、実行ロールの管理ポリシーのために `worker` と `reporter` がすべてのキューの受け手になり、誰でも入れられる `open` から `{}` で届くと答えます。`sqs:*` を持つ `reports` も受け手になり、注文 DB に `reports` 1 台で届くと答えます。どれも、state の実際の構成にない道です。
- 警告は、`InstanceMetrics` の `OrphanComponent` と `Unguarded`、`External198_51_100_0_24` と `Account444455556666` の `Unguarded` です。

**既存の出力:** 既存の state にはキュー、トピック、Lambda、IAM のリソースが 1 つもないので、生成の出力は変わりません。S3a への追加も、既存の出力を変えません ([S3a への追加](#s3a-への追加))。

## S3c: GCP からの生成

<!-- constrained-by #s3-メッセージを通る道 -->
<!-- constrained-by #s3b-aws-からの生成 -->
<!-- constrained-by #s2b-gcp-からの生成 -->

`infracle import terraform` は、Pub/Sub のトピック、Cloud Run のサービス、Cloud Run functions (`google_cloudfunctions2_function`) と、発行してよい部品を決める IAM の付与を、S3 の言語で書きます。言語にも、S3a の計算にも、何も足しません。網に付かないサービスと関数は、S3b で足した [S3a への追加](#s3a-への追加) で判定されます。`infracle drift` は、S2a と同じく `resistsCompromise` を持つモデルについてだけ比べます。

生成の規則は、試作 [pg_import.py](../prototype/terraform/pg_import.py) と、本物の `plan` から作った state で確かめました ([S3c の例](#s3c-の例))。食い違いの検査は、実装の段で確かめます ([P16](./roadmap.md#p16-キューとトピックの生成))。

### GCP の権限の読み方

<!-- constrained-by #チャネルの規則 -->

S3 の規則どおり、チャネルに入れられるかは権限だけで決めます。部品が発行できるのは、その部品が動くサービスアカウントが、発行を含むロールを、トピックかそのプロジェクトで持つときです。

- **部品が動くサービスアカウント:** インスタンスは `service_account` の `email`、Cloud Run のサービスは `template.service_account`、関数は `service_config.service_account_email` です。サービスアカウントを指定しないサービスは、Compute Engine の既定のサービスアカウントで動きます (「If you don't specify a service account when the Cloud Run resource is created, Cloud Run uses this service account」、[Cloud Run の文書](https://docs.cloud.google.com/run/docs/securing/service-identity)、2026-12-07 に読んだ)。refresh はその値を state に書くので、生成は state の値を読みます。
- **付与:** トピックの `google_pubsub_topic_iam_member`、`google_pubsub_topic_iam_binding`、`google_pubsub_topic_iam_policy` (`policy_data` の JSON の `bindings`) と、プロジェクトの `google_project_iam_member`、`google_project_iam_binding` の和です。プロジェクトの付与は、そのプロジェクトのトピックだけに効きます。トピックとサブスクリプションは、短い名前 (`orders`) と完全な名前 (`projects/<P>/topics/orders`) のどちらで書かれても同じものと読みます。短い名前のプロジェクトは、その名前を書いたリソースの `project` です。
- **フォルダと組織の付与、IAM の拒否ポリシーは読みません。** state にないのが普通だからです。拒否ポリシーを読まないのは、届く側に倒す規則です。
- **条件 (`condition`) は読みません。** 条件付きの付与は、付与したものと読み、`// note:` を残します。S3b と同じです。

**発行を含むロール:** Pub/Sub のロールのページ ([IAM roles and permissions: Pub/Sub](https://docs.cloud.google.com/iam/docs/roles-permissions/pubsub)、2026-12-07 に読んだ) は、パーミッションごとに、それを含む事前定義のロールを挙げます。生成は、`pubsub.topics.publish` と `pubsub.subscriptions.consume` の行をコードの表に持ちます。

| パーミッション | ロール (サービスエージェントのロールを除く) |
|---|---|
| `pubsub.topics.publish` | `roles/admin`、`roles/owner`、`roles/writer`、`roles/editor`、`roles/cloudbuild.builds.builder`、`roles/firebaserules.system`、`roles/pubsub.admin`、`roles/pubsub.editor`、`roles/pubsub.publisher`、`roles/composer.worker`、`roles/iam.dataScientist`、`roles/iam.devOps`、`roles/run.sourceDeveloper`、`roles/storagetransfer.transferAgent` |
| `pubsub.subscriptions.consume` | `roles/admin`、`roles/owner`、`roles/writer`、`roles/editor`、`roles/pubsub.admin`、`roles/pubsub.editor`、`roles/pubsub.subscriber`、`roles/composer.worker`、`roles/iam.dataScientist`、`roles/iam.devOps`、`roles/run.sourceDeveloper`、`roles/storagetransfer.transferAgent` |

- ページの行は、ほかにサービスエージェントのロールを、発行で 36、受信で 16 挙げます。名前が `serviceAgent` か `ServiceAgent` で終わるロールは、どちらも持つと読みます。届く側に倒す規則です。
- 表にない事前定義のロール (`roles/...`) は、発行も受信もしないと読みます。S3b の「中身の分からない管理ポリシーはすべてを許す」とは逆です。Google は、パーミッションを含むロールの一覧を公開するので、表を完全にできるからです。表にないロールを「発行できる」と読むと、ログやメトリクスを書くだけのロールのために、[S3c の例](#s3c-の例) の送り手が 9 から 25 に増えます。
- カスタムロール (`google_project_iam_custom_role`) は、state の `permissions` を読みます。state にないカスタムロール (`projects/<P>/roles/...` と `organizations/<O>/roles/...`) は、中身が分からないので、発行も受信もできると読み、`// note:` を残します。

**付与の主体 (`member`):**

| 主体 | 読み |
|---|---|
| `allUsers`、`allAuthenticatedUsers` | `sendersAll: true` |
| `serviceAccount:<email>` で、state のどれかの部品がそれで動く | その部品のすべてが送り手 |
| `serviceAccount:` で、Google が管理するもの (`@gcp-sa-<サービス>.iam.gserviceaccount.com` のすべて。サービスエージェント `service-<番号>@` とログのシンクの書き込み用 `p<番号>-<番号>@` を含む。ほかに `@cloudservices.gserviceaccount.com` と `@system.gserviceaccount.com`) | 送り手に数えない。プラットフォーム自身で、dead letter のような配送は受け手の側で読む |
| `serviceAccount:` で、state のプロジェクトのもの (`@<P>.iam.gserviceaccount.com` で、`<P>` が state のどれかのリソースの `project`。既定の `<番号>-compute@developer.gserviceaccount.com` も、state がプロジェクトの番号を持たないので、こちらに入れる) で、どの部品もそれで動かない | 送り手に数えず、`// note:` を残す (CI など、state の外の誰かが使う)。S3b の「どの部品も引き受けないロール」と同じ |
| `serviceAccount:` で、別のプロジェクトのもの | 攻撃者が乗っ取れる外部の部品 `Principal<名前>`。S3b の別のアカウントと同じ |
| `user:`、`group:`、`domain:` | 同じく外部の部品 `Principal<名前>`。人のアカウントも乗っ取れる |
| ほか (`principal://`、`projectOwner:` など) | 読まず、`// note:` を残す |

外部の主体は `member` の文字列ごとに 1 つです。名前は、`@` の前と、`@` の後の最初のラベルを、それぞれ語の頭を大文字にしてつなげたものです (`user:ops@example.com` は `PrincipalOpsExample`)。`user:ops@example.com` と `group:ops@example.com` のように名前が重なるときは、`member` の順に、2 つ目から `2`、`3` を付けます。`sendersAll` のトピックだけが挙げる主体は、部品を作りません (S3b の別のアカウントと同じ)。

### GCP の受け手

<!-- constrained-by #チャネルの規則 -->

トピックの受け手は、そのサブスクリプションが配る先と、トピックを名指すイベントトリガーの関数です。

- **push のサブスクリプション:** `push_config.push_endpoint` が、Cloud Run のサービスの `uri` か `urls`、または関数の `url` か `service_config.uri` と同じか、その下のパスなら、そのサービスか関数が受け手です。state のどれでもなければ、`// note:` だけを残します。
- **pull のサブスクリプション:** そのサブスクリプション自身への付与で、受信を含むロール (上の表) を持つサービスアカウントで動く部品が受け手です。GCP には、AWS のイベントソースマッピングに当たる「誰が取りに行くか」のリソースがないので、サブスクリプションごとの付与をその代わりに読みます。プロジェクトの付与は読みません。プロジェクトの受信の権限を持つ部品が、すべての pull のサブスクリプションの受け手になり、state の実際の構成にない道を答えるからです ([S3c の例](#s3c-の例) の「プロジェクトの受信の権限も読む」)。受け手のない pull のサブスクリプションは、`// note:` を残します。
- **BigQuery と Cloud Storage へのサブスクリプション:** state の外に配るので、`// note:` だけを残します。
- **dead letter:** `dead_letter_policy.dead_letter_topic` のトピックも、元のトピックの受け手です。配れなかったメッセージを Pub/Sub がそこへ送るので、攻撃者はわざと配れないメッセージで、dead letter のトピックの受け手に届けられます。
- **イベントトリガー:** `event_trigger.pubsub_topic` がトピックを名指す関数は、そのトピックの受け手です。トリガーが作るサブスクリプションは state にありません。

**サブスクリプションはトピックに畳みます。** サブスクリプションには誰も直接発行できないので、トピックとサブスクリプションの 2 段を書いても、判定は変わりません。2 段にすると、受け手のない pull のサブスクリプションもチャネルとして数えられ、受け手のないトピックが判定される (実際の道を表さない `met`) からです。トピックの `deliversTo` は、すべてのサブスクリプションの受け手を 1 つのロールに集めたものです。

**受け手のないトピック:** `deliversTo: []` と `// note:` を書きます。S3b の受け手のないキューと同じく、標的にすると `not decided` です。

**Cloud Run のサービスと関数は、網に付きません。** 要求は Google のフロントエンドを通って届き、VPC のアドレスでは受けません。`vpc_access` と `direct_vpc_network_interface` は外向きの通信のためなので、`attaches` に書きません。`ingress` が `INGRESS_TRAFFIC_ALL` (関数は `ingress_settings` が `ALLOW_ALL`) のときは、インターネットから呼べることを `// note:` に残します。その道 (呼び出しの IAM、`roles/run.invoker`) は S3c では読みません。

### S3c の生成

| state | 生成 |
|---|---|
| `google_pubsub_topic` | `Component`。`type: "topic"`、`scope: "global"` (トピックはリージョンを持たない)。`senders` (名前の順) か `sendersAll: true`、`deliversTo`、dead letter の受け手なら `fulfils`、`terraform` の順に書く |
| 受け手のあるトピック | 受け手のロール `<トピックの名前>Readers` (`label` は `"<アドレス> (readers)"`、`needs: 1`)。S3b と同じ形 |
| `google_cloud_run_v2_service` | 組み込みの `CloudRun`。`in` は `location` のリージョン、受け手なら `fulfils` |
| `google_cloudfunctions2_function` | 組み込みの `CloudFunctions`。同じ |
| 受け手のインスタンス | 既存の宣言の `fulfils` の後に、受け手のロールを足す |
| 別のプロジェクトのサービスアカウント、人 | `const Principal<名前>: Component = { label: "<member>", type: "external", scope: "external", attaches: [Internet], compromisable: true }` |
| `google_pubsub_subscription`、`google_pubsub_*_iam_*`、`google_project_iam_*`、`google_service_account` | 宣言にはせず、上の読みに使う。`// not modeled:` から外す |

**並び:** トピック (state の順)、受け手のロール (トピックの順)、Cloud Run のサービスと関数 (state の順)、外部の主体 (名前の順) を、ほかの宣言のあとに書きます。`// note:` は、ほかの `// note:` のあと、`// not modeled:` の前に、名指すリソースの state の順に並べ、外部の主体のメモを最後にします。`gcp` の import に `CloudRun` と `CloudFunctions` を足し、`location` のリージョンがなければ宣言します。外部の主体があれば `Internet` を宣言します (S3b と同じ)。

**メモの文:** [pg_import.py](../prototype/terraform/pg_import.py) の文のとおりです。

### S3c の食い違いの検査

<!-- constrained-by #s3b-の食い違いの検査 -->

S3b と同じ比べ方です。トピックの `senders`、`sendersAll`、`deliversTo` (受け手のアドレスの集合) を比べ、外部の主体は `label` で比べます。Cloud Run のサービスと関数は、既存の比べ方 (`in`) で比べます。

[pgsecure.tfstate.json](../prototype/terraform/pgsecure.tfstate.json) と、[S3c の例](#s3c-の例) のモデルで確かめる表です。この表の診断の数は、実装で確かめました。テストは `crates/infracle-cli/tests/terraform_pgsecure.rs` の `every_row_of_the_drift_table_gives_one_finding` と `without_resists_compromise_only_a_removed_resource_is_found` です。

| state の書き換え | 診断 |
|---|---|
| `google_pubsub_topic_iam_member.orders_app` を消す | `DriftMismatch` 1 つ (`PubsubTopicOrders` の `senders`) |
| `google_cloud_run_v2_service.worker` の `template.service_account` を `shop-pusher` にする | `DriftMismatch` 1 つ (`PubsubTopicResults` の `senders`) |
| `google_pubsub_topic_iam_member.open_all` を消す | `DriftMismatch` 1 つ (`PubsubTopicOpen` の `sendersAll`) |
| `google_pubsub_subscription.jobs_worker` を消す | `DriftMismatch` 1 つ (`PubsubTopicJobs` の `deliversTo`) |
| `google_pubsub_subscription_iam_member.results_reports` を消す | `DriftMismatch` 1 つ (`PubsubTopicResults` の `deliversTo`) |
| `google_cloudfunctions2_function.notifier` の `event_trigger` を空にする | `DriftMismatch` 1 つ (`PubsubTopicOrders` の `deliversTo`) |
| `google_cloud_run_v2_service.worker` を消す | `DriftMissing` 1 つ。`jobs` の受け手と `results` の `senders` は、それを除いて比べる |
| モデルから `resistsCompromise` を除き、上のどれかをする | 消したリソースの `DriftMissing` のほかは診断なし |

### S3c の例

[pgsecure.tf](../prototype/terraform/pgsecure.tf) は、[gsecure.tf](../prototype/terraform/gsecure.tf) の上に、トピック 8 つ、サブスクリプション 6 つ、Cloud Run のサービス 2 つ、関数 2 つと IAM の付与を足した構成です。provider (google 7.46.2) でダミーのトークンで取った本物の `plan` を、[make_pgsecure_state.py](../prototype/terraform/make_pgsecure_state.py) が apply と refresh の後の state ([pgsecure.tfstate.json](../prototype/terraform/pgsecure.tfstate.json)) にし、`gsecure` の state とつなぎます。`gsecure` の state は変えていません。app の 2 台は `shop-app`、reports は `shop-reports` のサービスアカウントで動きます。

- **app → `jobs` → `worker` → `results` → reports:** app のアカウントは `jobs` に発行できます。push のサブスクリプションが Cloud Run の `worker` を呼び、`worker` は `roles/pubsub.editor` で `results` に発行できます。`results` の pull のサブスクリプションには、`shop-reports` への `roles/pubsub.subscriber` の付与があります。`jobs` の配れないメッセージは `jobs-dead` に行きます。
- **`jobs` の付与には、人 (`user:ops@example.com`) も入っています。**
- **app → `orders` → `notifier`:** `notifier` はイベントトリガーで `orders` を読む関数です。`orders` には BigQuery へのサブスクリプションもあります。
- **`open`:** `allUsers` が発行できます。push で、サービスアカウントを指定しない Cloud Run の `intake` を呼びます。
- **`partner-in`:** 別のプロジェクトのサービスアカウントが発行できます。サービスアカウントを指定しない関数 `partner-sync` がトリガーで読みます。
- **`audit`:** `notifier` がカスタムロール (`pubsub.topics.publish` を含む) で、reports が条件付きの付与で発行できます。pull のサブスクリプションは、誰にも受信を付与していません。
- **プロジェクトの付与:** `worker` に `roles/pubsub.subscriber`、`roles/logging.logWriter`、app に `roles/monitoring.metricWriter`、どの部品も使わない `shop-ci` に `roles/editor`。
- **`orphan`:** 付与もサブスクリプションもありません。
- **ログのシンク:** `audit` には、Google が管理する書き込み用のアカウントへの付与もあります。送り手に数えません。

期待する出力は [pgsecure.expected.infra](../prototype/terraform/pgsecure.expected.infra) です。ほかに、`gsecure` のリソースを除いた Pub/Sub だけの state ([palone.expected.infra](../prototype/terraform/palone.expected.infra)、リージョン、`Internet`、`gcp` の import を S3c が書く) と、`qsecure` の state につないだ state ([pgq.expected.infra](../prototype/terraform/pgq.expected.infra)、S3b のメモのあとに S3c のメモ) の答えも、試作で取りました。生成する部分は次のとおりです (一部)。

```text
const InstanceReports: GceInstance = { label: "google_compute_instance.reports", ..., fulfils: [BackendServiceReports, RegionBackendServiceAdmin, PubsubTopicResultsReaders], terraform: "google_compute_instance.reports" }
const PubsubTopicJobs: Component = { label: "google_pubsub_topic.jobs", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB, PrincipalOpsExample], deliversTo: [PubsubTopicJobsReaders], terraform: "google_pubsub_topic.jobs" }
const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], deliversTo: [], fulfils: [PubsubTopicJobsReaders], terraform: "google_pubsub_topic.jobs_dead" }
const PubsubTopicOpen: Component = { label: "google_pubsub_topic.open", type: "topic", scope: "global", sendersAll: true, deliversTo: [PubsubTopicOpenReaders], terraform: "google_pubsub_topic.open" }
const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], deliversTo: [PubsubTopicResultsReaders], terraform: "google_pubsub_topic.results" }
const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicJobsReaders], terraform: "google_cloud_run_v2_service.worker" }
const Cloudfunctions2FunctionNotifier: CloudFunctions = { label: "google_cloudfunctions2_function.notifier", in: AsiaNortheast1, fulfils: [PubsubTopicOrdersReaders], terraform: "google_cloudfunctions2_function.notifier" }
const PrincipalOpsExample: Component = { label: "user:ops@example.com", type: "external", scope: "external", attaches: [Internet], compromisable: true }
```

[pgsecure.intent.infra](../prototype/terraform/pgsecure.intent.infra) は、`gsecure` の 5 つの検査 (`BatchA` を含む) と、サービス、関数、トピックへの 6 つの検査を持ちます。期待する出力を `infracle compromise` (`9530ebf`) に通した答えと、選ばなかった読みの答えを比べます。

- pull のサブスクリプションの受け手を読まない
- プロジェクトの受信の権限も、pull の受け手と読む
- 表にない事前定義のロールも、発行できると読む
- サブスクリプションを、トピックと受け手の間のチャネル (`senders: []`) として書く
- 人の主体を、外部の部品にせず `// note:` だけにする

`App` は `InstanceAppA` か `InstanceAppB` のどちらか、`Worker` は `CloudRunV2ServiceWorker`、`Ops` は `PrincipalOpsExample`、`Partner` は `PrincipalSyncPartnerProject`、`Notifier` は `Cloudfunctions2FunctionNotifier`、ほかは宣言の名前の `Instance` を除いたものです。「同じ」は S3c の列と同じ答えです。

| 検査 | S3c | pull を読まない | プロジェクトの受信も読む | 表にないロールも発行 | サブスクリプションをチャネルに | 人は note だけ |
|---|---|---|---|---|---|---|
| `SqlDatabaseInstanceOrders, 1` | unmet {App}、{Bastion}、{Worker, Reports, Ops} | unmet {App}、{Bastion} | 同じ | 同じ | 同じ | unmet {App}、{Bastion} |
| `InstanceReports, 1` | unmet {App}、{Bastion}、{Worker, Ops} | unmet {App}、{Bastion} | 同じ | 同じ | 同じ | unmet {App}、{Bastion} |
| `BatchA, 1` | unmet {App}、{Bastion, Reports}、{Worker, Reports, Ops} | unmet {App}、{Bastion, Reports} | 同じ | 同じ | 同じ | unmet {App}、{Bastion, Reports} |
| `InstanceMetrics, 0` | met | 同じ | 同じ | 同じ | 同じ | 同じ |
| `SqlDatabaseInstanceCache, 0` | unmet {} | 同じ | 同じ | 同じ | 同じ | 同じ |
| `CloudRunV2ServiceWorker, 1` | unmet {App}、{Ops} | 同じ | unmet {App}、{Ops}、{Bastion, Reports} | 同じ | 同じ | unmet {App} |
| `CloudRunV2ServiceIntake, 0` | unmet {} | 同じ | 同じ | 同じ | 同じ | 同じ |
| `Cloudfunctions2FunctionNotifier, 1` | unmet {App} | 同じ | 同じ | unmet {App}、{Worker, Ops} | 同じ | 同じ |
| `Cloudfunctions2FunctionPartnerSync, 0` | met {Partner} | 同じ | 同じ | met {App}、{Partner}、{Worker, Ops} | 同じ | 同じ |
| `PubsubTopicAudit, 1` | not decided | 同じ | met {Notifier, App}、{App, Reports}、{Bastion, Reports}、{Worker, Reports, Ops} | 同じ | 左の列と同じ met | 同じ |
| `PubsubTopicJobsDead, 1` | unmet {App}、{Ops} | 同じ | 同じ | 同じ | 同じ | unmet {App} |

- **ops の人のアカウントを乗っ取れば、worker に届きます** ({Ops})。`jobs` の付与に人が入っているためです。worker を足場に `results` に発行でき、reports に届きます ({Worker, Ops})。S2b までの生成は、Pub/Sub も Cloud Run も書かない (`// not modeled:`) ので、どちらの道も見えませんでした。
- **dead letter のトピックにも、`jobs` に発行できれば届きます。** `jobs-dead` に発行を許された主体はサービスエージェントだけですが、配れないメッセージは Pub/Sub が転送します。
- **誰でも発行できる `open` の読み手には、何も乗っ取らずに届きます** (`{}`)。
- **別のプロジェクトのアカウントを 1 つ乗っ取れば、`partner-sync` に届きます** ({Partner})。
- **選ばなかった読みは、答えを広げすぎるか、道を落とします。** プロジェクトの受信の権限を読めば、`worker` が `audit` と `jobs-dead` の pull のサブスクリプションの受け手にもなります。表にないロールも発行できると読めば、`worker` のログを書くロールのために、`worker` がすべてのトピックに発行できると答えます。サブスクリプションをチャネルにすれば、受け手のない `audit` が中継として判定されます。pull の受け手を読まないか、人を `// note:` だけにすれば、ops の人から worker と reports に届く道が消えます。
- 警告は、`External198_51_100_0_24`、`PrincipalOpsExample`、`PrincipalSyncPartnerProject` の `Unguarded` と、`PubsubTopicOrphan` の `OrphanComponent` です。

**既存の出力:** 試作を、今の生成の出力と、すべての既存の state (`shop`、`secure`、`gshop`、`gsecure`、`hybrid`、`edge`、`cfsecure`、`qsecure`) に通しました。変わるのは `gsecure` と `cfsecure` だけで、`google_service_account.app` と `google_service_account.reports` の `// not modeled:` の 2 行が消えます。S3c はサービスアカウントを付与の主体として読むからです。

## 段階

1. **S1 (実装済み):** 言語への追加、計算、`infracle compromise`、`verify` の判定、サンプル。手で書いたモデルで動かします。テストは `crates/infracle-cli/tests/compromise.rs` で、サンプルと 4 つの変形と、試作の `office` モデル (`python3 prototype/compromise_proto.py office`) を、試作の出力 (`crates/infracle-cli/tests/oracle/compromise*.txt`) と照らします。
2. **S2a (実装済み):** AWS の生成と食い違いの検査 ([S2a: AWS からの生成](#s2a-aws-からの生成))。`keepsSource`、起点から何にも届かないときの `not decided`、`allows` に名指しされた部品の `OrphanComponent` の除外。サンプルは `samples/terraform-secure/` です。S1 への追加のテストは `crates/infracle-cli/tests/compromise.rs` で、試作の `keepsSource` の 4 つの変形を試作の出力と照らします。生成と食い違いのテストは `crates/infracle-cli/tests/terraform_secure.rs` で、`secure.expected.infra` との一致、例の 3 つの判定、発信元の規則と `guardedBy` とリスナーの場合ごとの state の書き換え、食い違いの表の行ごとの診断を確かめます。
3. **S2b (実装済み):** GCP の生成と食い違いの検査 ([S2b: GCP からの生成](#s2b-gcp-からの生成))。言語に `passthrough` を足します。試作の oracle (`crates/infracle-cli/tests/oracle/compromise.txt`) には、試作の変形の 3 行 (`variant NLB keepsSource, batch allows the NLB's subnet` と `variant passthrough` の 2 つ) が加わります。サンプルは `samples/terraform-gcp-secure/` です。`passthrough` のテストは `crates/infracle-cli/tests/compromise.rs` で、3 つの変形を試作の出力と照らし、中継が自分では発信元にならないこと (`Internet` からも、横からも) と連鎖を確かめます。生成と食い違いのテストは `crates/infracle-cli/tests/terraform_gsecure.rs` で、`gsecure.expected.infra` との一致、例の 5 つの判定、fixture が通らない場合ごとの state の書き換え (行は `gfw_import.py` の出力から取った)、食い違いの表の行ごとの診断、AWS と GCP を合わせた state を確かめます。gshop と edge の生成は、`scripts/gen-oracle.sh` が `gfw_import.py` で作る oracle (`crates/infracle-cli/tests/oracle/terraform/gshop.gfw_import.txt`、`edge.gfw_import.txt`) と照らします。
4. **S2c (実装済み):** Cloudflare の生成と食い違いの検査 ([S2c: Cloudflare からの生成](#s2c-cloudflare-からの生成))。ゾーンからオリジンへの中継、プロキシしないロードバランサー、Cloudflare の IP の範囲を許すオリジンの規則。言語への追加はありません。サンプルは `samples/terraform-cloudflare-secure/` です。テストは `crates/infracle-cli/tests/terraform_cfsecure.rs` で、`cfsecure.expected.infra` との一致、例の 5 つの判定、ゾーンの中継と範囲の読みの場合ごとの state の書き換え (ほかにインターネットに付く部品がない state を含む)、食い違いの表の行ごとの診断を確かめます。
5. **S3:** メッセージを通る道 ([S3: メッセージを通る道](#s3-メッセージを通る道))。キューとトピックを、権限で入り、受け手に配る中継として加えます。S3a は実装済みです ([S3a で解釈した点](#s3a-で解釈した点))。テストは `crates/infracle-cli/tests/channels.rs` で、試作の S3 の 8 つの変形を試作の出力 (`crates/infracle-cli/tests/oracle/compromise.txt` に 8 行が加わります) と照らし、チャネルを標的にする場合、中継が送らないこと、各診断を確かめます。閉包の単調さは `crates/infracle-core/src/compromise.rs` の単体テストが確かめます。サンプルは `samples/compromise/queue.infra` です。S3b は実装済みです ([S3b: AWS からの生成](#s3b-aws-からの生成)、[S3b で解釈した点](#s3b-で解釈した点))。サンプルは `samples/terraform-queue-secure/` で、テストは `crates/infracle-cli/tests/terraform_qsecure.rs` です。`qsecure.expected.infra` と `qalone.expected.infra` との一致、例の 10 の判定、IAM の読み方の場合ごとの state の書き換え (行は `q_import.py` の出力から取った)、食い違いの表の行ごとの診断を確かめます。S3c も実装済みです ([S3c: GCP からの生成](#s3c-gcp-からの生成)、[S3c で解釈した点](#s3c-で解釈した点))。サンプルは `samples/terraform-pubsub-secure/` で、テストは `crates/infracle-cli/tests/terraform_pgsecure.rs` です。`pgsecure.expected.infra`、`palone.expected.infra`、`pgq.expected.infra` (S3b の state とつないだもの) との一致、例の 11 の判定、権限とサブスクリプションの読み方の場合ごとの state の書き換え (行は `pg_import.py` の出力から取った)、食い違いの表の行ごとの診断を確かめます。
6. **後の段:** 集合ごとに攻撃者のたどる道を出すこと、チャネル以外の認証情報と権限 (IAM のロール、サービスアカウント、鍵)、ポート、外向きの規則、乗っ取りの難しさの重み。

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

### S2a で解釈した点

<!-- constrained-by #言語と-s1-への追加 -->
<!-- constrained-by #生成 -->
<!-- constrained-by #食い違いの検査 -->

S1 と同じく、決めていない点は届くと数える側で読みました。生成の並びとメモの文は、[sg_import.py](../prototype/terraform/sg_import.py) に合わせました。

**S1 への追加**

- **`not decided` の 2 つの理由:** 標的が `attaches` を持たず、起点も何にも届かない検査は、標的の理由 (`the target attaches to no network`) を出します。S1 の出力を変えないためです。
- **起点が届く:** 起点のネットワークから、どれかの部品の `attaches` のどれかへ経路で届けば、届くとします。ファイアウォールは見ません。起点に直接付く部品も届く部品です。
- **`keepsSource` の連鎖:** 中継が持ってくる発信元の集合は、`keepsSource` の中継を通るたびに、接続した者 (起点のネットワーク、乗っ取った部品、前の中継) と、それが持ってきた集合を足します。`keepsSource` のない中継を通ると、空に戻ります。試作のとおりです。
- **`keepsSource` を書いてよい部品:** `forwardsTo` が空 (`forwardsTo: []`) か、ない部品に書くと、値が `false` でも `InvalidClause` です。位置は `keepsSource` の項目の名前です。
- **`OrphanComponent` の除外:** `allows` に部品として名指しされたものだけです。`allows` のネットワークに付く部品や、`allows` のファイアウォールが守る部品は、この理由では除きません。

**生成**

- **`guardedBy` の並び:** グループの ID の順です。`allows` は名前の順で、同じ名前は 1 つにします。`forwardsTo` は、リスナー (state の順)、リスナーの規則 (state の順) で見つけた順で、同じロールは 1 つにします。
- **S2a のメモの並び:** `guardedBy` のメモ (インスタンス、ロードバランサー、データベースの順に、それぞれ state の順)、グループのメモ (グループの state の順に、インラインの `ingress`、`aws_security_group_rule`、`aws_vpc_security_group_ingress_rule` の順で規則ごとに、CIDR、グループの参照、プレフィックスリストの順)、リスナーとリスナーの規則のメモの順です。同じ文のメモは 1 つにします。
- **`aws_lb_listener_rule`:** 転送先を読みますが、`// not modeled:` に残します。この文書は消える型をセキュリティグループの 3 つと書き、試作もそうするからです。リスナーの `load_balancer_arn` か、規則の `listener_arn` が state にないものは、メモなしに読みません。
- **CIDR としても IP アドレスとしても読めない値:** `allowsAll` とし、`// note:` に `<CIDR> is not a CIDR block; it is counted as allowing every source` と残します。届く側に倒す読みです。
- **`/` のない IP アドレス:** 1 つのホストとして読みます。IPv4 は `/32`、IPv6 は `/128` を、書かれた文字列の後ろに足して、以降は長さを書いた場合と同じに扱います。`10.0.16.2` と `10.0.16.2/32` は 1 つの外部の発信元で、名前は `External10_0_16_2_32` です。
- **CIDR の読み方:** ホストのビットは落とします (`10.0.11.7/24` は `10.0.11.0/24`)。照らすネットワークは、VPC とサブネットの `cidr_block` (IPv4) と T2 が `cidr` を書いたネットワークで、同じ版 (IPv4 か IPv6) どうしだけを比べます。`/32` に当たるのは IPv4 の `private_ip` で、同じアドレスのインスタンスが 2 つあれば state の後のものです。
- **外部の発信元の名前:** CIDR の文字列の英数字でない文字を 1 つずつ `_` にし、両端の `_` を除いて `External` の後に付けます (`2001:db8::/32` は `External2001_db8___32`)。規則に書かれた文字列ごとに 1 つ作るので、同じ範囲を別の書き方で書けば別の発信元です (長さのない IP アドレスと、その `/32` か `/128` は同じ書き方です)。外部の発信元を作れば、インターネットゲートウェイがなくても `Internet` を書きます。
- **state にないグループを持つ部品:** RDS の Multi-AZ なら、そのプライマリとスタンバイを並べます。
- **`keepsSource`:** `preserve_client_ip` が文字列の `"false"` (大文字と小文字は区別しない) か真偽の `false` のときだけ、IP を保たないと読みます。属性がなければ保ちます (AWS の既定)。転送先のロールが 1 つもない NLB は、`forwardsTo` も `keepsSource` も書きません。
- **`Firewall` という名前:** 生成する宣言の名前に使いません (組み込みの型の名前と同じ扱い)。

**食い違いの検査**

- **比べる値:** `allows`、`guardedBy`、`forwardsTo` の要素は、`terraform` を持つ宣言ならアドレス、持たないネットワークなら `cidr`、それ以外 (外部の発信元、RDS のメンバー、手で書いた宣言) は `label` で比べます。生成は RDS のメンバーに `aws_db_instance.orders (primary)` の形の `label` を書くので、`allows` に書いたメンバーはこれで比べます。
- **`allowsAll` が違うとき:** `allowsAll` の違いだけを出し、`allows` は比べません。両方が `allowsAll` なら `allows` は比べません。
- **`guardedBy` を比べる部品:** `aws_instance`、`aws_lb`、`aws_db_instance` (Multi-AZ ならロールの位置で、メンバーの和) だけです。ほかの部品 (NAT ゲートウェイ、GCP や Cloudflare の部品) は state が何も示さないので比べません。属性のない古い fixture の部品は、空と比べます。`forwardsTo` と `keepsSource` は `aws_lb` だけを比べます。
- **`resistsCompromise` のないモデル:** `terraform` を持つ `Firewall` は、state にあるか (`DriftMissing`) だけを見ます。`DriftKind` も出しません。
- **メッセージ:** `allowsAll: model false, state true`、`allows: model [...], state [...]`、`guardedBy: ...`、`member guardedBy: ...` (ロールの位置)、`forwardsTo: ...`、`keepsSource: model true, state false` の形です。`bounds:` 行は変えません。

**サンプルとテスト**

- `samples/terraform-secure/intent.infra` は、[secure.intent.infra](../prototype/terraform/secure.intent.infra) の前に `// expect:` の行を足したものです。サンプルを走査するテストが、その行を要るためです。
- 図のテストは、サンプルの標準エラー出力が空であることを求めていました。この例は `InstanceMetrics` の `OrphanComponent` を出すので (上の「S2a の例」)、警告だけなら許すように変えました。

### S2b で解釈した点

<!-- constrained-by #言語と-s1-への追加-s2b -->
<!-- constrained-by #s2b-の生成 -->
<!-- constrained-by #s2b-の食い違いの検査 -->

S2a と同じく、決めていない点は届くと数える側で読みました。生成の文と並びは、[gfw_import.py](../prototype/terraform/gfw_import.py) に合わせました。試作と違う点は、そう書きます。

**言語と S1 への追加**

- **`passthrough` を書いてよい部品:** `keepsSource` と同じく、`forwardsTo` が空か、ない部品に書くと、値が `false` でも `InvalidClause` です。位置は `passthrough` の項目の名前です。
- **`keepsSource` との組:** 両方が `true` のときだけ `InvalidClause` で、位置は `passthrough` の項目です。片方が `false` なら誤りにしません (`allowsAll: false` と `allows` の組と同じ扱い)。
- **連鎖:** 発信元の集合は、`keepsSource` か `passthrough` の中継を通るたびに、接続した者と、それが持ってきた集合を足します。`passthrough` の中継の先の中継から見ると、`passthrough` の中継自身も「接続した者」なので集合に入ります。この文書の `K` の定義どおりです。先のファイアウォールがその中継を許すかは、中継自身が発信元でないことと別に、その先の中継の読みで決まります。
- **自分では発信元にならない:** `passthrough` の中継を乗っ取っても、中継の位置から直接ほかの部品に接続する手は数えません (中継に入った後の手は、持ってきた発信元だけで決まります)。`Unguarded` の検査も同じです。

**生成**

- **参照の解き方:** `target`、`url_map`、`backend_service`、`network` は、指す型のどれかの `self_link` か `id` に等しいリソース、なければ末尾の名前 (`name`) が等しいただ 1 つのリソースに解きます。試作のとおりで、T3 のほかの参照の解き方とは別です。
- **転送先が state にないメモ:** 試作は値のない参照を Python の `None` と書きますが、`(none)` と書きます (`backend service (none) is not in the state`、`URL map (none) is not in the state`)。fixture と gshop、edge では起きません。
- **TCP と SSL のプロキシ:** `forwardsTo` は書きますが、T3 の「`target` がプロキシでない」のメモはそのまま残ります。T3 の出力を変えないためです。
- **CIDR の読み方:** S2a のとおりです。`/` のない IP アドレス (`10.0.16.2`) は、1 つのホストとして `/32` (IPv6 は `/128`) と読みます。試作 (Python の `ip_network`) と同じ読みです。外部の発信元の名前は、書かれた文字列に長さを足したものです (`External10_0_16_2_32`)。IP アドレスでも CIDR でもない値は `allowsAll` にし、メモを残します。生成が試作と違うのは、メモの `(none)` と、メモのない state の空行だけです。
- **照らすネットワーク:** GCP の規則は、GCP のサブネットワークと `cidr` を書いたネットワークだけに照らします。AWS のグループは、AWS の VPC とサブネットと `cidr` を書いたネットワークだけに照らします。`/32` に当たるのも、同じクラウドのインスタンスだけです。
- **`guardedBy` の並び:** 規則は名前の順です。暗黙の拒否だけのときは、ネットワークインターフェースの順です (試作のとおり)。
- **ネットワークインターフェースのないインスタンス:** 当たる規則も暗黙の拒否もないので、`guardedBy: []` を書きます (試作のとおり)。S1 は空の並びを `guardedBy` がないのと同じに読み、誰からでも接続できる側になります。
- **メモのない state:** 試作は `// note:` が 1 つもない state で、`// not modeled:` の前に空行を 1 つ残します。この実装は残しません。
- **AWS と GCP を合わせた state:** 宣言は、AWS のグループの `Firewall` (state の順)、GCP の規則の `Firewall` (state の順)、暗黙の拒否 (state のネットワークの順)、外部の発信元 (CIDR の文字列ごとに 1 つ、両方のクラウドで共有し、文字列の順) の順です。メモは、S2a のメモの後に S2b のメモです。同じ文は全体で 1 つにします。

**食い違いの検査**

- **比べる値:** 暗黙の拒否は `label` (`google_compute_network.ops (implied deny)`) で比べます。`passthrough` の違いは `passthrough: model false, state true` の形です。`forwardsTo` と `passthrough` は転送ルール (`google_compute_global_forwarding_rule`、`google_compute_forwarding_rule`) を比べ、`guardedBy` は `google_compute_instance` を比べます。
- **`Firewall` にならない規則:** `DriftKind` の文は ``` `X` is a firewall, but the state's `<address>` makes none: a rule is a firewall when it is an enabled ingress rule that allows ``` です。許可も拒否もない規則も含みます。その規則は、`guardedBy` を比べる前に両側から除きます。

**サンプルとテスト**

- `samples/terraform-gcp-secure/` は `generated.infra` (`gsecure.expected.infra` と同じ) と、[gsecure.intent.infra](../prototype/terraform/gsecure.intent.infra) の前に `// expect:` の行を足した `intent.infra` です。
- edge の生成のテストは、T3 の試作の出力 (`edge.expected.infra`) と照らしていました。S2b の生成は `forwardsTo` とメモを足すので、`gfw_import.py` でその出力から作った oracle と照らすように変えました。`edge.expected.infra` は変えていません。
- fixture が通らない場合 (state にないネットワーク、規則のないネットワーク、ファイアウォールポリシー、ターゲットプールとターゲットインスタンス、TCP と SSL のプロキシ、state にない参照、ルートアクション、LB のない範囲、プロキシ専用サブネットより広い CIDR、`network_ip` に等しい `/32`、サブネットに含まれる CIDR、読めない CIDR、テンプレートに当たる発信元と対象、2 つのネットワークのインスタンス、`::/0`、URL マップのルートアクションとルートの規則、同じ名前の 2 つのバックエンドサービス、ロードバランサーのスキームとリージョン、プロキシ専用サブネットの 3 つの `purpose`、Google の範囲より広い CIDR など 52 の書き換え) は、`gfw_import.py` が S2b の前の生成の出力に足す行と照らします。

## 範囲に入れないもの

- 脆弱性があるかどうか。接続できる部品は、乗っ取れるとみなします。
- 侵害の確率や攻撃にかかる時間。
- 侵害のあとの可用性 (乗っ取った部品を止める攻撃)。故障のシナリオで書けます。
- GCP の拒否の規則と優先度 (S2b は許可の規則だけで決める)、ネットワークと階層型のファイアウォールポリシー (階層型は組織とフォルダに付き、プロジェクトの state に現れない)。
- Identity-Aware Proxy の TCP 転送を通る道。IAP はインターネットの利用者を、経路のない内部の VM に中継します。中継先は IAM で決まり、S1 は認証情報と権限を読まないので、この道は見えません。
- Cloud SQL の承認済みネットワークと Auth Proxy、URL マップのルートアクションの重み付きバックエンドサービス、ターゲットプール。
- Cloudflare の WAF、レート制限、Access、Authenticated Origin Pulls (S2c)。どれも、オリジンが証明書を確かめるか、要求の中身で決まり、state から読めません。Cloudflare Tunnel も読みません ([cloudflare.md](./cloudflare.md#範囲に入れないもの))。

### S3a で解釈した点

<!-- constrained-by #s3-の言語への追加 -->
<!-- constrained-by #チャネルの規則 -->
<!-- constrained-by #s3-の診断 -->

S1 と同じく、決めていない点は届くと数える側で読みました。出力の形は変えていません。チャネルのないモデルの出力は 1 バイトも変わりません (884 個の出力で確かめました)。

- **チャネルであること:** `deliversTo` のメンバーが 1 つでもある部品がチャネルです。`deliversTo: []` は、チャネルとして働かない点では書かないのと同じです (`guardedBy: []` と同じ)。ただし書いてあるので、`senders` と `sendersAll` の `InvalidClause` (`deliversTo` がない) は出しません。
- **`sendersAll: false` だけ:** 書いたものとして読み、誰も入れられないチャネルです。`UnrestrictedChannel` は出しません。`senders: []` と同じです。`senders` と `sendersAll: false` を両方書けば、`senders` だけが効きます。
- **`UnrestrictedChannel` の出し方:** `resistsCompromise` のないモデルでも、`check`、`compromise`、`verify` に出します。`Unguarded` と違い、攻撃者の起点に頼らない書き漏れだからです。`avail`、`cuts`、`impact`、`paths`、`diagram` には出しません。診断の位置は部品の宣言で、出す順は `Unguarded`、`Untyped` のあとです。
- **`Unguarded` と `Untyped` の走査:** 試作の `main()` の走査は、チャネルのないモデルでしか動かず、チャネルの扱いを決めていません。次のとおりにしました。チャネルは接続の標的にならないので、`Unguarded` にも `Untyped` にもなりません。足場にもなりません (「チャネルへ入れた」位置から接続はしません)。メッセージで配られた受け手は、接続されたのではないので、`Unguarded` にも `Untyped` にもなりません。ただし、乗っ取った受け手は足場になるので、そこから接続できる `guardedBy` のない部品は、ほかの足場と同じく警告します。この走査は、何でも乗っ取ってよいときの閉包を使うので、チャネルを通って乗っ取れる部品も足場に数えます。
- **標的がチャネルのとき:** チャネルは `attaches` を持たなくてよいので、`the target attaches to no network` にしません。ロールの標的なら、メンバーにチャネルが 1 つでもあれば同じです。
- **`the origin reaches no component`:** 起点から経路でどの部品にも届かなくても、どれかのチャネルに起点から入れられる (`sendersAll: true`、または `senders` も `sendersAll` も書かない) ときは、この理由で `not decided` にしません。メッセージが届く道があるからです。
- **チャネルが自分自身に送る:** 乗っ取ったチャネル (`compromisable: true`) は自分には送りません (試作と同じ)。
- **経路のホップのチャネル:** 妨げません。チャネルが `attaches` を持ち経路のホップになっても、接続の標的にならないだけです。
- **`OrphanComponent`:** `deliversTo` を持つ部品と、`senders` に名指しされた部品は、ロールのメンバーでなくても `OrphanComponent` になりません。ファイアウォールの `allows` に名指しされた部品と同じ扱いです。
- **配られる受け手が網に付かないとき:** どれかのチャネルの `deliversTo` のロールのメンバーである部品も、標的にして `the target attaches to no network` にしません ([S3a への追加](#s3a-への追加))。チャネルでもなく、そのメンバーでもなく、網に付かない部品は、これまでどおり `not decided` です。

### S3b で解釈した点

<!-- constrained-by #s3b-の生成 -->
<!-- constrained-by #s3b-の食い違いの検査 -->
<!-- constrained-by #aws-の権限の読み方 -->

S1 と同じく、決めていない点は届く側で読みました。生成の文と並びは、[q_import.py](../prototype/terraform/q_import.py) に合わせました。試作と違う点は、そう書きます。

- **JSON でないポリシー:** 試作は止まります。この実装は、文がないものとして読み、`// note: <where>: the policy is not JSON; it is not read` を残します。`<where>` は、インラインのポリシーなら `<ロールのアドレス> (<名前>)`、顧客管理のポリシーとリソースのポリシーなら、そのリソースのアドレスです。
- **state にないロール:** 試作は止まります。この実装は、インスタンスプロファイルの `role` が state にないロールなら、そのインスタンスをロールを引き受ける部品に数えません。関数の `role` が state にないロールを指すときも同じです。
- **引き受ける部品の数え方:** プロファイルは名前で、ロールは `name` で引きます。同じ名前が 2 つあれば state の後のものです。
- **`Condition`:** 空の `Condition` (`{}`) も、条件ありと読みます。キーは小文字にし、`// note:` には名前の順に書きます。
- **ワイルドカード:** `*` と `?` だけです (`[` は文字のまま)。IAM に文字クラスはありません。試作は Python の `fnmatch` で、`[seq]` を文字クラスと読みます。ARN と動作の名前に `[` はないので、`[` を含むパターンのほかは同じです。
- **ARN が決まらないとき:** キュー、トピック、関数に `arn` がなければ ``<アドレス>: the state has no `arn` ``、リージョンかアカウントを持たなければ ``<アドレス>: the ARN `<ARN>` does not name a region and an account`` で、`import` と `drift` は止まります。
- **関数の `guardedBy` の比べ方:** インスタンスと同じく、`vpc_config` を持たない関数も、グループのない部品として比べます。
- **`sendersAll` のチャネルが名を挙げる別のアカウント:** 部品を作らず、`// note:` も残しません ([AWS の権限の読み方](#aws-の権限の読み方) の「別のアカウントを外部の部品にする理由」)。設計の表はこの場合を決めていなかったので、S2c の `allowsAll` と Cloudflare の範囲の規則に合わせました。試作も同じに直しました。
- **`senders` を書かないチャネル:** 食い違いの検査は、誰でも入れられるもの (`sendersAll: true`) と読みます。S3 の規則と同じです。
- **`senders` のロール:** 食い違いの検査は、ロールのメンバーを部品として比べます。
- **診断の数:** 1 つの宣言に 1 つです。`senders` と `deliversTo` が両方違えば、1 つの診断に `; ` でつなぎます。`sendersAll` が違うときは、`senders` を比べません (`allowsAll` と `allows` と同じ)。

### S3c で解釈した点

<!-- constrained-by #s3c-の生成 -->
<!-- constrained-by #s3c-の食い違いの検査 -->
<!-- constrained-by #gcp-の権限の読み方 -->

S3b と同じく、決めていない点は届く側で読みました。生成の文と並びは、[pg_import.py](../prototype/terraform/pg_import.py) に合わせました。試作と違う点は、そう書きます。

- **サービスと関数の並び:** Cloud Run のサービスをすべて書いてから、関数を書きます。試作と同じです。
- **サービスエージェントのロール:** 名前が大文字小文字を問わず `serviceagent` で終わるロールを、発行も受信もできると読みます。[GCP の権限の読み方](#gcp-の権限の読み方) の「`serviceAgent` か `ServiceAgent`」より広く、届く側に倒れます。試作も同じです。
- **止まる場合:** `name` のないトピック、`location` のないサービスと関数は、`import` を止めます。試作も止まります。
- **`topic` のない付与とサブスクリプション:** 付与は `// note:` を残さずに読み飛ばします。サブスクリプションは `// note: <アドレス>: the topic  is not in the state` を残します。試作はどちらでも止まります。provider のスキーマでは `topic` は必須なので、本物の state には現れません。
- **条件の `title` が null:** `// note:` には空として書きます (`the condition  is not read`)。試作は `None` と書きます。
- **子モジュール:** 子モジュールのリソースも読みます。試作はルートのモジュールだけを読みます。
