# infracle CLI リファレンス

<!-- constrained-by ./design.md#検査 -->
<!-- constrained-by ./design.md#出力の約束 -->
<!-- constrained-by ./network.md#各検査への波及 -->
<!-- constrained-by ./compromise.md#コマンド -->

この文書は `infracle` コマンドのサブコマンド、フラグ、終了コード、出力の形を定めます。言語の構文は [language-reference.md](./language-reference.md) にあります。

## サブコマンド

```text
infracle check  <path>
infracle avail  <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N]
infracle cuts   <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N]
infracle impact <path> [--basis estimate|sla] [--bdd-nodes N]
infracle verify <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N] [--faults N] [--state-cap N]
infracle paths  <path>
infracle compromise <path> [--max-set N]
infracle diagram <path> [--view placement|network|architecture]
infracle presets [<module>]
infracle import terraform <state.json> [-o <file> [--check]]
infracle drift  <path> <state.json>
infracle lsp
```

`<path>` は `.infra` ファイル、または `MODEL` ファイルを置いたディレクトリです ([MODEL](#model))。ディレクトリは、その下の `.infra` ファイルをパスの順にすべて読み、1 つのモデルとして扱います。ただし `export interface` を持つファイル (ライブラリ) はメンバーにならず、`import` されたときにだけ読みます。モデルのディレクトリの外のライブラリも、`import` のパスで読めます。ライブラリのファイルを渡すと、そのライブラリを解決して診断を出し、サービスのないモデルとして扱います ([import.md](./import.md))。

| サブコマンド | 出すもの |
|---|---|
| `check` | 静的検査の診断だけ。数値は計算しない |
| `avail` | サービスごとの基本事象、厳密な稼働率、フェイルオーバー項、switchover 込みの稼働率、soft 依存まで稼働する確率、SLO 判定、停止の回数と平均の長さ、`maxOutages` の判定。接続 (`Flow`) と回線 (`Link`) があれば、サービスの後に、接続ごとの稼働率 (端から端) と回線ごとの稼働率 (単体)。[接続と回線](#接続と回線) を見る |
| `cuts` | サービスごとの最小カットセットと、接続ごとの最小カットセット |
| `impact` | 基本事象ごとの影響範囲と、サービスごとの重要度。[impact](#impact) を見る |
| `verify` | `avail`、`cuts`、`impact` の全部と、すべての `survives`、`tolerates`、`meetsRto`、`meetsRpo` の判定と、すべての `property` の判定と、すべての `resistsCompromise` の判定 |
| `paths` | 接続ごとの道を 1 行ずつ。数値を読まないので基底によらない。[paths](#paths) を見る |
| `compromise` | `resistsCompromise` の検査ごとの最小侵害集合と判定。数値を読まない。[compromise](#compromise) を見る |
| `diagram` | モデルの Mermaid の構成図を標準出力へ。単一障害点に印を付ける。[diagram](#diagram) を見る |
| `presets` | 組み込みモジュールの `interface` の一覧。[presets](#presets) を見る |
| `import terraform` | Terraform の state から生成した `.infra` を標準出力か `-o` のファイルへ。[import terraform](#import-terraform) を見る |
| `drift` | モデルと Terraform の state の食い違い。[drift](#drift) を見る |
| `lsp` | 言語サーバーを標準入出力で動かす。[lsp](#lsp) を見る |

## フラグ

| フラグ | 既定 | 意味 |
|---|---|---|
| `--basis estimate` または `sla` | `estimate` | 計算の基底。`estimate` は `estimate` と `mtbf`/`mttr` を、`sla` は `sla` だけを使う |
| `--max-cut N` | 3 | 列挙する最小カットセットの最大の大きさ。`tolerates` の探索には効かない |
| `--bdd-nodes N` | 500000 | BDD の節点数の上限。超える計算は `not decided` になる |
| `--faults N` | 1 | `.faults(n)` を持たない性質が起こしてよい故障の数 |
| `--state-cap N` | 1000000 | 性質 1 つの探索が保持する状態数の上限。反例が見つからないまま超える性質は `not decided` になる |
| `--max-set N` | 3 | `compromise` だけ。列挙する最小侵害集合の最大の大きさ。`resistsCompromise(T, n)` の `n` がこれより大きい検査は `n` まで調べる |

`--faults` と `--state-cap` は `verify` だけが読みます。`avail`、`cuts`、`impact` は受け取って使いません。`--max-cut` は `impact` に効きません。`--basis` は性質、`meetsRto`、`meetsRpo` に効きません。どちらも常に `estimate` 基底の構造を読みます。停止の頻度は `--basis sla` では出ません。


## 終了コード

| コード | 意味 |
|---|---|
| 0 | すべての判定が met で、数値の欠けも上限超えもない |
| 1 | unmet の判定が 1 つ以上ある、またはエラー (診断のエラー、読み込めないファイル、フラグや引数の誤り) がある |
| 2 | not decided が 1 つ以上あり、unmet はない |

`resistsCompromise` の判定も同じ規則に従います。`compromise` は `resistsCompromise` の判定だけで、`verify` はほかの判定と合わせて終了コードを決めます。`resistsCompromise` のないモデルでは、`compromise` は判定を出さず 0 で終わります。

unmet は not decided より優先します。`not decided` を `met` とみなすことはありません。数値を出せない稼働率、フェイルオーバー項、カットセットも not decided に数えます。

性質の反例は、出す前に自分で再生して、条件を破ることと、活性なら振る舞いの公平性を確かめます。確かめられない反例は、判定ではなく検査器の不具合です。そのとき判定語は `tool bug` になり、`a counterexample failed its self-check` と理由を出して、終了コードは 1 です。`unmet` とは区別します。

## 出力の形

<!-- constrained-by ./temporal.md#探索 -->

出力は標準出力に出ます。先頭は必ず `bounds:` 行です。

```text
bounds: exact availability by ROBDD (node cap 500000); cut sets up to size 3; basis estimate; failover term first order
```

`check` の `bounds:` 行は `bounds: static checks only; no numeric bound applies` です。`paths` の `bounds:` 行は `bounds: simple paths from the route tables, at most 1024 per flow; no figure is read` です。

性質を持つモデルの `verify` では、`bounds:` 行の終わりに `; properties by exhaustive search (state cap N, faults F unless a property sets its own)` が付きます。`resistsCompromise` を持つモデルの `verify` では、さらに `; minimal compromise sets up to size 3, routes and firewalls only, no port, egress rule or credential is read; every element is up` が付きます。`compromise` の `bounds:` 行は [compromise](#compromise) にあります。

`check`、`compromise`、`verify` は、`resistsCompromise` を持つモデルで `Unguarded` と `Untyped` の警告を出します ([compromise.md](./compromise.md#診断))。チャネル (`deliversTo` を持つ部品) に `senders` も `sendersAll` もないモデルでは、`resistsCompromise` がなくても `UnrestrictedChannel` の警告を出します ([compromise.md](./compromise.md#s3-の診断))。ほかのコマンドは出しません。

`bounds:` 行の次に診断が出ます。エラーを先に、ソース順に並べます。形は `path:line:col: severity[Code]: message` です。エラーがあると、そこで終わります。`check` は、エラーがなければ最後に `ok` を出します。`avail`、`impact`、`verify` を `--basis sla` で実行すると、`sla` が 100 の事象に `PerfectSla` の警告が加わり、ほかの警告と同じ並びに入ります ([cloudflare.md](./cloudflare.md#100-の-sla-の警告))。同じ 3 つのコマンドは、`sla` を持つロールが `degradedBelow` を書いていて、契約がそれを読めなくするときに `DegradedBelowUnderSla` も出します ([degraded.md](./degraded.md#rust-の変更))。警告は終了コードを変えません。

破損の項目 (`corrupts`、`maxDetection`、`retention`) の診断は、次の形です。コードの条件は [language-reference.md](./language-reference.md#診断) にあります。

```text
m.infra:14:10: error[DetectionMissing]: scenario `Bad` corrupts a role but has no `maxDetection`
m.infra:4:11: error[RetentionMissing]: component `Snap` backs up role `Db`, which scenario `Bad` corrupts, but has no `retention`
m.infra:14:10: error[InvalidClause]: scenario `Idle` has `maxDetection` but corrupts no role; no check reads it
m.infra:20:1: error[InvalidClause]: `corrupts` needs role `Cache` to have a `replication` clause
m.infra:9:11: warning[UnusedBackupClause]: component `Spare` has `retention` but backs up no role; no check reads it
```

`degradedBelow` の診断は、次の形です。`DegradedBelowUnderSla` は `--basis sla` の `avail`、`impact`、`verify` だけが出し、位置は `degradedBelow` の名前です。

```text
m.infra:20:54: error[DegradedBelowUnderNeeds]: role `AppTier` has degradedBelow 1 under its needs 2; a role that serves is not degraded
m.infra:20:54: warning[DegradedBelowUnreachable]: role `AppTier` has degradedBelow 3 but 2 member(s); it is never up
samples/degraded/degraded.infra:21:49: warning[DegradedBelowUnderSla]: role `Database` has `degradedBelow` but its `sla` covers its members under --basis sla; no level read sees it lose them; use --basis estimate to count them
```

診断の後に、サービスごとの節が続きます。

```text
service Checkout "注文確定"
  basic events:            11: App1, App2, Az1, Az2, Db1, Db2, Dns, Lb, NatA, PayGw, Tokyo
  availability (exact):    99.88363%
  switchover term:         0.00083%
  avail. with switchover:  99.88280%
  fully up:                99.78375%
  slo 99.9% / 30d: unmet  (expected downtime 50.6 min, budget 43.2 min)
  outages:                 not decided (RateMissing: Dns, Lb, NatA, PayGw)
  minimal cut sets (size <= 3): 10
    {Az1}
    {Dns}
    {App1, App2}
```

- `basic events` は、サービスが構造として依存する基本事象の数と、名前順の一覧です。
- `availability (exact)` は、ROBDD で求めた厳密な稼働率です。百分率を小数点以下 5 桁で示します。丸めは有理数のまま行います。
- `switchover term` は、`mode: "failover"` のロールごとに、切り替えの頻度に `switchover` を掛けた和です。切り替えは、事象 1 つの故障でプライマリが止まり、サービスは止まらない遷移です。式は [formal.md](./formal.md#稼働率と-slo-の判定) にあります。切り替えの最中の故障を無視する一次近似です。
- `avail. with switchover` は、`1 - ((1 - 稼働率) + フェイルオーバー項)` です。
- `fully up` は、どの部分も縮退していない確率です。soft 依存まで稼働し、`degradedBelow` を持つロールが余裕の台数まで稼働している状態です。サービスのレベルが `up` である確率と同じです。
- `slo` 行は、不稼働率 `(1 - 稼働率) + フェイルオーバー項` を `1 - slo` と有理数で比べた判定です。想定停止時間とエラーバジェットを、期間に対する分で示します。`slo` を持たないサービスにこの行はありません。
- `avail. (mtbf/mttr)` は、停止の頻度と矛盾しない稼働率です。各事象の `mtbf / (mtbf + mttr)` から求め、`estimate` を使いません。`availability (exact)` と違うときだけ出ます。
- `outages` は、年あたりの停止回数 `F + F_sw`、1 回あたりの平均の長さ、内訳です。`structure` は構造による停止 `F = Σ I(e) × w_e` と、その 1 回あたりの平均 `(1 - A) / F` です。`switchover` は切り替えによる停止 `F_sw` と、その平均 `U_sw / F_sw` です。1 年は 8760 時間です。平均の長さは分で、小数点以下 1 桁です。回数は小数点以下 2 桁です。停止の回数が 0 の部分は、平均を出しません。サービスの台に `mtbf` と `mttr` のどちらかを持たない事象があれば `not decided (RateMissing: A, B)`、`--basis sla` なら `not decided (NoRatesUnderSla)` です。
- `outage objective N/y` は、`maxOutages` を持つサービスだけに出ます。`F + F_sw` が `N` 以下なら `met`、超えれば `unmet`、`outages` が `not decided` なら `not decided` で、理由は同じです。`outages` 行だけの `not decided` は、`maxOutages` がなければ終了コードに入れません。
- `minimal cut sets` は、大きさの昇順、同じ大きさでは名前順に並べます。大きさ 1 のカットセットが単一障害点です。

`mtbf` と `mttr` がすべての事象にあるモデルでは、`outages` に数値が出ます。`samples/checkout/checkout-outage.infra` の `Checkout` です。

```text
  slo 99.9% / 30d: met  (expected downtime 26.7 min, budget 43.2 min)
  avail. (mtbf/mttr):      99.95761%
  outages:                 12.19 per year, mean 18.7 min  (structure 6.83/y x 32.6 min; switchover 5.37/y x 1.0 min)
  outage objective 15/y:   met
```

`verify` は、サービスの節の末尾に重要度の表を足し、全サービスの節の後に影響範囲の表を出します。[impact](#impact) を見てください。その後に空行を置き、アサーションを宣言の順に出します。

```text
survives(Checkout, LoseAz1): unmet  [down]
  asserted at samples/checkout/checkout.infra:51:1
survives(Checkout, LoseCache): met  [degraded]
meetsRto(Checkout, LoseAz1): not decided (RepairUnbounded: Az1; mean recovery 4h from mttr)
meetsRto(Checkout, LoseApps): unmet  (recovers at 2h by repair of App1 via AppTier; objective 15m)
  asserted at samples/checkout/checkout.infra:54:1
meetsRto(Checkout, LoseCache): met  (recovers at 0s; objective 15m)
meetsRpo(Checkout, LoseAz1): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
tolerates(Checkout, 1).over("zone"): unmet  counterexample {Az1}
  Az1 declared at samples/checkout/checkout.infra:8:8
```

- `survives` は判定の後に `[up]`、`[degraded]`、`[down]` を付けます。`.fullyUp()` を付けた検査は、`survives(Api, LoseAz2).fullyUp(): unmet  [degraded]` のように、見出しに `.fullyUp()` を書きます。レベルが `up` でなければ unmet です。unmet のときは、アサーションの位置を `asserted at` で示します。`corrupts` のロールのデータを持つメンバーは、時刻 0 に止まったものとして判定します。
- `tolerates` が unmet のときは、最小のカットセットを反例に出し、その基本事象の宣言位置を 1 つずつ示します。`.fullyUp()` を付けた `tolerates` は、`.over(...)` の後ろに `.fullyUp()` を書き、`degraded` にする故障のカットセットも数えます。空のカットセットは `counterexample {}` で、宣言位置の行はありません。
- `meetsRto` は、判定の後に括弧で、サービスが戻る時刻と、それを決めたノードの連鎖と、目標を示します。unmet のときは、アサーションの位置も `asserted at` で示します。[`meetsRto`](#meetsrto) を見る。
- `meetsRpo` は、判定の後に括弧で、失うデータの時間幅と、それを決めたロールと理由を示します。unmet のときは、アサーションの位置も `asserted at` で示します。[`meetsRpo`](#meetsrpo) を見る。

### meetsRto

<!-- derived-from ./rto.md#判定 -->

`meetsRto(S, Sc)` の行は、判定の後に括弧で、次の順に示します。

```text
meetsRto(Checkout, LoseAz1): met  (recovers within 60s by switchover of Database; objective 15m)
meetsRto(Checkout, LoseApps): unmet  (recovers at 2h by repair of App1 via AppTier; objective 15m)
meetsRto(Checkout, LoseAz1): not decided (RepairUnbounded: Az1; mean recovery 4h from mttr)
```

- `recovers at T` は、`maxRepair` のない故障事象がない、または結果に効かないときの、正確な復旧時刻です。
- met で `maxRepair` のない故障事象が早められるときは `recovers within T` です。`T` は、その事象が戻らないとした場合の時刻で、最悪の側です。
- unmet で `maxRepair` のない故障事象が遅らせうるときは `recovers no earlier than T` です。`T` は、その事象がすぐ戻るとした場合の時刻で、最良の側です。
- `by repair of X` は、`X` の修理が時刻を決めたことを、`by switchover of R` は、フェイルオーバーロール `R` が、すでに稼働しているスタンバイへ切り替わるまでの時間が決めたことを示します。時刻が 0 のときは、決めたものがないので `by` を付けません。
- `via A -> B` は、サービスと `by` の対象の間にあるノードです。フェイルオーバーロールのスタンバイが修理を待ってから切り替わったときは、`R (switchover 60s)` と切り替えの時間を添えます。同じ時刻を決めた経路が複数あるときは、短い経路、それも同じなら宣言の早いものを示します。
- `by restore of R from B` は、`destroys` の項目でロールのデータを持つメンバーがすべて失われた、または `corrupts` の項目で壊れた `R` を、使えるバックアップ `B` から戻した時刻です。破損の場合の時刻 0 は、破損に気づいた時刻で、気づくまでの時間は入りません。`B` が先に戻る必要があるときは、経路に `B` が入ります。使えるバックアップがなければ `recovers at never` です。
- `not decided` の `RepairUnbounded` は、`maxRepair` がなく、判定が修理を待つ事象と、`maxRestore` がなく、判定が復元を待つバックアップを名前順に出します。`mean recovery` は、`mttr` を修理時間として求めた復旧時刻です。判定には使いません。必要な `mttr` がなければ出しません。
- 時間は、1 より大きい個数になる最大の単位で示します。`60s`、`15m`、`4h`、`24h` の形です。

### meetsRpo

<!-- derived-from ./rpo.md#判定 -->

`meetsRpo(S, Sc)` の行は、判定の後に括弧で、損失と、損失を決めたロールと、その理由を示します。決めたロールは、サービスが hard 依存でたどれる、`replication` を持つロールのうち損失が最大のものです。同じなら宣言の早いロールです。

```text
meetsRpo(Checkout, LoseAz1): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
meetsRpo(Checkout, LoseAz1): met  (loss 5s: Database fails over to Db2, replication async, maxLag 5s; objective 5m)
meetsRpo(Checkout, LoseBothAzs): unmet  (loss 24h: Database restores from Snap, backupInterval 24h; objective 5m)
meetsRpo(Checkout, LoseTokyo): unmet  (loss unbounded: Database lost Db1, Db2 and its backups Snap)
meetsRpo(Checkout, BadMigration): unmet  (loss 30h: Database rolls back to Snap, backupInterval 24h + maxDetection 6h; objective 5m)
meetsRpo(Checkout, BadMigrationShort): unmet  (loss unbounded: Database corrupted and no backup outlives detection; objective 5m)
```

- `R keeps its primary` は、プライマリが止まっていない行で、損失は 0 です。
- `R fails over to X, replication sync` と `R fails over to X, replication async, maxLag T` は、失われていないスタンバイ `X` に昇格する行です。
- `R waits for the repair of its only copy` は、データが残るメンバーがプライマリだけの行で、損失は 0 です。
- `R restores from B, backupInterval T` は、すべてのメンバーが失われ、失われていないバックアップのうち `backupInterval` が最小の `B` から戻す行です。
- `R lost A, B and its backups C` は、メンバーもバックアップも失われた行です。損失は `unbounded` で、上限がないので `objective` は添えません。バックアップがなければ `and has no backups` です。
- `R rolls back to B, backupInterval T + maxDetection D` は、シナリオが `corrupts` する `R` を、使えるバックアップのうち `backupInterval` が最小の `B` へ戻す行です。損失は `T + D` です。スタンバイと複製の方式は数えません。
- `R corrupted and no backup outlives detection` は、`R` が `corrupts` され、使えるバックアップがない行です。`destroys` で失われたバックアップしかない場合も、この形です。損失は `unbounded` ですが、破損の行は `objective` を添えます。使えるバックアップとは、`destroys` で失われておらず、`retention >= backupInterval + maxDetection` を満たすものです。
- 到達できる `replication` 付きのロールがないサービスは、`not decided (NoDataRole)` です。検査したデータがないので、損失 0 の met とは言いません。
- 損失は宣言された上限だけから決まるので、データを持つロールがあれば `not decided` にはなりません。

アサーションの次に、`property` を宣言の順に出します。

```text
property NoSplitBrain: unmet  [17 states]
  declared at samples/failover/failover.infra:16:10
  singleActive(Database)  "two members never accept writes at once"
  counterexample, a shortest path:
    1. Fail(Isolate:Db1)
    2. Detect(Database)
    3. Promote(Database,Db2)
  state reached: down {Isolate:Db1}; Database active Db2 (serving), believed by Db1, Db2
property DbSelfHeals: met  [17 states]
  declared at samples/failover/failover.infra:19:10
  recovers(Orders).faults(1)  "one failure recovers by failover alone"
```

- 先頭の行は `property <Id>: <判定>  [<状態数> states]` です。状態数は、その性質の探索が保持した状態の数です。
- 次の 2 行は、宣言の位置 (`Id` の位置)、書いたとおりの形とチェーン、ラベルです。判定によらず出ます。
- 安全性の反例は、条件を破る状態への最短の経路です。動作を番号付きで示し、最後に到達した状態を `state reached` で示します。
- 活性の反例は、弱公平な振る舞いです。番号付きの動作は、前置き、橋、ループの順に並びます。`--- down from here on` の前が前置きで、後ろがその状態から公平な終端へ向かう橋です。終端が停止なら `--- stops: no weakly fair action is enabled` で終わります。公平な成分なら `--- then repeats forever` のあとに、繰り返す動作が続きます。
- 動作の名前は `Fail(e)`、`Repair(e)`、`Detect(Role)`、`Resume(Role)`、`Promote(Role,Member)`、`StepDown(Role,Member)` です。分断事象は `Isolate:Member` で、`Fail(Isolate:Db1)` のように書きます。

### 接続と回線

<!-- derived-from ./network.md#出力の例 -->

モデルに `Flow` か `Link` があると、`avail` と `verify` は、全サービスの節の後に、`flows` と `links` の表を出します。`flows` は接続ごとの稼働率 (端から端) で、`links` は回線ごとの稼働率 (単体) です。どちらもなければ、その表と見出しを出しません。

```text
flows
  UserIn   利用者 → ALB            99.98441%
  PayA     app (1a) → 決済         99.92631%
  LedgerA  app (1a) → 台帳 (社内)  99.91549%
links
  Dx1      専用線 1 (TY2)          99.87456%
```

- 1 行は、名前、ラベル、稼働率です。名前の列とラベルの列は、`flows` と `links` を合わせて最も長い値より 2 桁広く、稼働率の列を揃えます。幅は表示の幅で数えます。漢字とかなは 2 桁、ほかは 1 桁です。
- 接続の稼働率は、`estimate` 基底なら `estimate` と `mtbf`/`mttr`、`sla` 基底なら `sla` から求めます。道が共有するゾーンや回線は 1 度だけ数えます。回線の稼働率は、回線自身と `in` のドメインの AND です。
- 数値を持たない事象が台にある接続や回線は、`not decided (no figure for A, B)` です。終了コードは 2 になります。

`cuts` と `verify` は、サービスの節の後に、接続ごとの節を宣言の順に出します。形は、サービスの最小カットセットと同じです。

```text
flow PayA "app (1a) → 決済"
  minimal cut sets (size <= 3): 5
    {Az1}
    {Igw}
    {Internet}
    {NatA}
    {Tokyo}
```

`verify` の出力の順は、サービスの節、`flows` と `links`、接続ごとのカットセット、影響範囲の表、アサーション、性質、`resistsCompromise` です。`resistsCompromise` の行の形は [compromise](#compromise) と同じで、検査のあいだに空行を置きません。`survives` と `tolerates` は、サービスのほかに接続も引数に取り、判定の形は同じです。`impact` の影響範囲の表と重要度の表には、回線と、数値を持つネットワークの基本事象も並びます。

## paths

`infracle paths <path>` は、接続ごとの道を出します。数値を読まないので、`--basis` も、そのほかのフラグも持ちません。道は、モデルを読み込むときに経路表から求めたもので、`avail`、`cuts`、`verify` が読む回路の道と同じです。先頭の `bounds:` 行と診断は、ほかのコマンドと同じで、エラーがあるとそこで終わります。

```text
bounds: simple paths from the route tables, at most 1024 per flow; no figure is read

UserIn  利用者 → ALB
  Internet -> Igw -> Vpc -> local(Vpc) -> PublicA
  Internet -> Igw -> Vpc -> local(Vpc) -> PublicB
PayA  app (1a) → 決済
  PrivateA -> NatA -> PublicA -> Igw -> Internet
LedgerA  app (1a) → 台帳 (社内)
  PrivateA -> Dx1 -> OnPrem
  PrivateA -> Dx2 -> OnPrem
```

- 接続ごとに、`名前  ラベル` の行と、道が 1 行ずつ続きます。接続は宣言の順です。
- 道の 1 行は、通るネットワークを、ホップ (コンポーネントか回線) で結んだものです。ローカル経路で届いたところは `local(P)` と書きます。`P` は、そのローカル経路が通る共通の祖先のネットワークです。
- 道は、経路表のホップの順、始点と終点のネットワークの組の順に並びます。
- 接続が 1 つもなければ `no flows` を出します。終了コードは 0 です。

## compromise

<!-- constrained-by ./compromise.md#計算 -->

`infracle compromise [--max-set N] <path>` は、`resistsCompromise` の検査ごとに、最小侵害集合と判定を出します。数値を読まないので、`--basis` も、そのほかの計算のフラグも持ちません。先頭の `bounds:` 行と診断は、ほかのコマンドと同じで、エラーがあるとそこで終わります。`samples/compromise/shop.infra` の出力の始まりです。

```text
bounds: minimal compromise sets up to size 3; routes and firewalls only, no port, egress rule or credential is read; every element is up
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

resistsCompromise(Orders, 1) from Internet: unmet
  minimal compromise sets (size <= 3): 2
    {AppA}
    {AppC}

resistsCompromise(Audit, 3) from Internet: met
  minimal compromise sets (size <= 3): 0
```

- 検査ごとに、空行、`resistsCompromise(T, n) from N: 判定` の行、集合の数の行、集合が 1 行ずつ続きます。検査は宣言の順です。`N` は起点のネットワークで、`.from` を省いた検査では `Internet` です。
- 数の行の `size <= L` の `L` は、`--max-set` と `n` の大きい方です。判定は、大きさ `n` 以下の集合がなければ `met` です。
- 標的 (ロールならメンバーすべて) が `attaches` を持たない検査は、`resistsCompromise(T, n) from N: not decided (the target attaches to no network)` の 1 行だけを出し、数の行と集合を出しません。ほかに unmet がなければ終了コードは 2 です。
- 標的は `attaches` を持つが、起点から経路でどの部品にも届かない (ファイアウォールは見ない) 検査は、同じく `resistsCompromise(T, n) from N: not decided (the origin reaches no component)` の 1 行だけです。両方に当たる検査は、標的の理由を出します。
- 集合は大きさの順、同じ大きさでは名前の順に並び、集合の中も名前の順です。空集合は `{}` と書き、あればそれだけが集合です。
- 攻撃者のたどる道は出しません。
- `resistsCompromise` が 1 つもなければ、`bounds:` 行と診断だけを出し、終了コードは 0 です。

## diagram

<!-- constrained-by ./diagram.md -->

`infracle diagram [--view placement|network|architecture] <path>` は、モデルの Mermaid の `flowchart` を標準出力へ書き、単一障害点に印を付けます。図の作り方と規則は [diagram.md](./diagram.md) にあります。

- `--view` は `placement` (既定)、`network`、`architecture` です。`architecture` は、レビューや資料に使う構成図です。リクエストの通り道の順に部品を結び、単一障害点を 2 つの強さで描き分けます ([アーキテクチャの図](./diagram.md#アーキテクチャの図))。`--basis` とそのほかの計算のフラグは受け付けません。単一障害点は構造だけで決まるからです。
- 標準出力は図だけで、先頭の `bounds:` 行も、Markdown の囲みもありません。診断は標準エラー出力へ出します。
- モデルにエラーがあれば、`check` と同じ診断を出し、図は出さずに終了コード 1 です。警告だけなら、警告を出したうえで図を出し、終了コード 0 です。
- 単一障害点の計算が BDD の節点数の上限を超えたときは、理由を出し、図は出さずに終了コード 2 です。

`samples/failover/failover.infra` の配置の図です。

```text
flowchart TB
  %% infracle diagram --view placement
  %% single points of failure: none
  subgraph Az1["Az1<br/>zone a"]
    Db1["Db1<br/>db primary"]
  end
  subgraph Az2["Az2<br/>zone c"]
    Db2["Db2<br/>db standby"]
  end
  Database(["Database<br/>db<br/>failover, 1 of 2"])
  Orders[["Orders<br/>orders"]]
  Db1 -->|primary| Database
  Db2 --> Database
  Orders --> Database
  classDef spof stroke:#c00,stroke-width:3px
```

## not decided

判定を決められないとき、判定語は `not decided (理由)` になります。理由は 9 つです。`impact` も同じ理由を使います。

| 理由 | 意味 |
|---|---|
| `no figure for A, B` | 基底が要る数値を持たない基本事象が、サービスの台にある。1.0 とみなさない |
| `FailoverRateMissing: R: E has no mtbf` | ロール R のプライマリを止める基本事象 E が `mtbf` を持たず、故障率を出せない。部分和で判定しない |
| `BDD node cap N exceeded` | BDD の節点数が上限を超えた |
| `RateMissing: A, B` | 停止の頻度に、サービスの台にある基本事象 A、B の `mtbf` と `mttr` が要るが、どちらかがない。`estimate` は代わりにならない |
| `NoRatesUnderSla` | `--basis sla` には故障率がないので、停止の頻度を出せない |
| `VacuousUnderSla: E absorbed by A, B` | `--basis sla` で、アサーションが故障させる事象 E が、サービスの回路にある `sla` ノード A、B に覆われて隠れている。`met` と読める出力は、検査していない構成を検査済みに見せるので出さない。残った回路が `unmet` を示す場合も `not decided` になる。複数の事象は `;` で区切る |
| `RepairUnbounded: E, F; mean recovery T from mttr` | `meetsRto` の判定が、`maxRepair` のない故障事象 E、F の修理、または `maxRestore` のないバックアップ E、F の復元に左右される。上限のない時間を待つので、met とも unmet とも言えない。`mean recovery` は `mttr` から求めた参考値で、必要な `mttr` がなければ付かない |
| `NoDataRole` | `meetsRpo` のサービスが、hard 依存で `replication` 付きのロールに到達しない。損失を求めるデータがないので、met としない |
| `state cap N reached` | 性質の探索が状態数の上限 N に達し、反例も見つかっていない。到達していない状態に反例があるかもしれないので、`met` とはしない。上限までに反例が見つかれば、その判定が優先する |

稼働率が `not decided` でも、構造だけで決まるカットセットとアサーションは出ます。

## 例

```text
$ infracle verify samples/checkout/checkout-fixed.infra
$ infracle avail samples/checkout/checkout-fixed.infra --basis sla
$ infracle cuts samples/checkout/checkout.infra --max-cut 2
$ infracle impact samples/checkout/checkout-fixed.infra --basis sla
$ infracle check models/
$ infracle verify samples/failover/failover.infra --faults 2
$ infracle verify samples/failover/failover-fenced.infra --state-cap 3
$ infracle paths samples/network/shop-network.infra
$ infracle cuts samples/network/shop-network-split.infra
```

2 つ目は、契約の下限だけを根拠にした稼働率です。SLO を満たさないので、終了コードは 1 です。同じ基底の `verify` では、ゾーンを故障させるアサーションが `not decided (VacuousUnderSla: ...)` になります。SLO を持たず、ほかに unmet がなければ、そのアサーションだけで終了コードは 2 です。4 つ目は、契約の下限だけを根拠にした影響範囲と重要度です。契約に覆われた事象が `not decided` なので、終了コードは 2 です。6 つ目は、`.faults(n)` を持たない性質の故障の数を 2 にします。7 つ目は、状態数の上限が 3 なので、2 つの性質がどちらも `not decided` になり、終了コードは 2 です。8 つ目は、ネットワークの例の接続ごとの道、9 つ目は、専用線を 2 拠点に分けた版の、サービスと接続ごとの最小カットセットです。

## impact

`infracle impact <path>` は、サービスごとの重要度の表と、モデル全体の影響範囲の表を出します。先頭の `bounds:` 行と診断は、ほかのコマンドと同じです。`verify` は同じ表を出します。重要度は各サービスの節の末尾に、影響範囲は全サービスの節の後に付きます。

```text
service Checkout "注文確定"
  importance (Birnbaum), by I(e) descending:
    PayGw  I(e)  99.98911%  gain   0.04999%  switchover share   0.00000%
    Lb     I(e)  99.94411%  gain   0.00500%  switchover share   0.00000%
    ...
    Az1    I(e)   0.20918%  gain   0.00010%  switchover share   0.00019%
    ...
    Db1    I(e)   0.09544%  gain   0.00005%  switchover share   0.00083%

blast radius (one basic event down at a time):
  Az1: down -; degraded Checkout
  Db1: down -; degraded -
  Dns: down Checkout; degraded -
```

- 重要度の表は、サービスの台の基本事象ごとに 1 行です。`I(e)` の降順、同値は名前順に並べます。
- `I(e)` は Birnbaum 重要度 `A(e が稼働) - A(e が故障)` です。事象を他の事象と同じ BDD 上で稼働か故障に固定して、有理数のまま求めます。`A = A(e が故障) + p_e × I(e)` が成り立ちます。
- `gain` は、その事象が壊れなくなったときの稼働率の増分 `A(e が稼働) - A` です。`I(e) × (1 - p_e)` に等しくなります。
- `switchover share` は、`switchover term` のうち、その事象が起こす分です。その事象の故障がプライマリを止めてサービスは止めない遷移の頻度に `switchover` を掛け、ロールをまたいで足します。全事象の和が `switchover term` です。`I(e)` には含めません。フェイルオーバーのプライマリは、スタンバイが代わるので `I(e)` が小さく、`switchover share` が大きくなります。
- 百分率は小数点以下 5 桁で、有理数のまま丸めます。
- 影響範囲の表は、事象の名前順に 1 事象 1 行です。その事象だけが壊れたとき、止まるサービス (`down`) と縮退するサービス (`degraded`) を名前順に出します。どちらもなければ `-` です。止まるのも縮退するのもないサービスは、どちらにも出ません。事象だけを故障させるシナリオに対する `survives` と同じ判定です。`degradedBelow` を持つロールは、余裕の台数を割る事象の行で、それに頼るサービスを `degraded` にします。
- 事象は、すべての障害ドメイン、コンポーネント、回線と、数値を持つネットワークです。`--basis sla` では、`sla` を持つロールも加わります。表のサービスの列は、サービスだけです。接続は並びません。

`--basis sla` で、サービスの回路にある `sla` ノードに覆われた事象は、`not decided` です。重要度の表では、数値の行の後に名前順で出します。影響範囲の表では、そのサービスの行を事象の行の下に字下げして出します。

```text
    Az1       not decided (VacuousUnderSla: Az1 absorbed by App1, Database, NatA)
  Az1: down -; degraded -
    Checkout: not decided (VacuousUnderSla: Az1 absorbed by App1, Cache, Database, NatA)
```

稼働率が `not decided` のサービスは、表の代わりに `  importance: not decided (理由)` の 1 行を出します。理由は稼働率と同じです。`mtbf` を持たない事象の `switchover share` だけが、その行の中で `not decided (FailoverRateMissing: ...)` になります。`not decided` があれば、終了コードは 2 です。

## presets

`infracle presets [<module>]` は、`import` で読める組み込みの `interface` を一覧します。モジュールを省くと、すべてのモジュールを出します。モデルは読みません。`bounds:` 行も出しません。

```text
<module>.<Id>  extends <Type>  "<label>"  <field>...  source = "<source>"  asOf = "<date>"
```

例:

```text
aws.Ec2Instance  extends Component  "EC2 単一インスタンス"  type: "vm"  sla = 99.5  in: Zone  source = "https://aws.amazon.com/compute/sla/"  asOf = "2026-12-03"
```

- 1 つの `interface` が 1 行です。モジュールの順、ファイルの順に並びます。
- `<field>` は既定値 `name = value` か制約 `name: constraint` で、`label`、`source`、`asOf` を除いて、書かれた順に出ます。`source` と `asOf` は最後です。ラベルは `extends` の次に出ます。
- `interface` がなければ `no built-in interfaces` を出します。終了コードは 0 です。
- 組み込みモジュールにない名前は、標準エラー出力に理由を出して終了コード 1 です。

## import terraform

<!-- constrained-by ./terraform.md#対応表-t1aws -->
<!-- constrained-by ./terraform.md#t3-gcp -->
<!-- constrained-by ./cloudflare.md#c2-terraform-からの生成 -->
<!-- constrained-by ./compromise.md#s2a-aws-からの生成 -->
<!-- constrained-by ./compromise.md#s2b-gcp-からの生成 -->
<!-- constrained-by ./terraform-flow.md#コマンドに足すもの -->

`infracle import terraform <state.json> [-o <file> [--check]]` は、`terraform show -json` が state について出す JSON から、骨組みのモデルを標準出力に書きます。モデルは読みません。`bounds:` 行も出しません。対応するリソース、生成する宣言、決めた点は [terraform.md](./terraform.md) と、Cloudflare は [cloudflare.md](./cloudflare.md#c2-terraform-からの生成) にあります。

```text
// generated by infracle import terraform from shop.tfstate.json
import { Ec2Instance, InternetGateway, NatGateway, RdsMultiAz, SiteToSiteVpn, Subnet, Vpc } from "aws"

const ApNortheast1: Region = { label: "ap-northeast-1" }
...
const SubnetPrivateA: Subnet = { label: "aws_subnet.private[\"a\"]", in: ApNortheast1a, partOf: VpcShop, routes: { default: NatGatewayNatA, Cidr192_168_0_0_16: VpnConnectionOnprem }, terraform: "aws_subnet.private[\"a\"]" }
...

// note: aws_dx_connection.ty2: no private virtual interface reaches a VPC; no link is written
// note: aws_subnet.private["a"]: route 192.168.0.0/16 -> aws_vpn_gateway.vgw: aws_vpn_connection.onprem is the gateway's only connection; that it carries the route is assumed
```

- 1 行目は、元のファイルの名前 (ディレクトリを除く) を書いた `// generated by` の行です。次に、使う型だけの `import` の行が、モジュールごとに 1 行ずつ続きます。`aws`、`gcp`、`cloudflare` の順です。型を使わなければ、`import` の行はありません。
- 読むリソースは、AWS (T1、T2、S2a のセキュリティグループとロードバランサーの転送先)、Google Cloud (T3、S2b のファイアウォール規則と転送ルールの転送先)、Cloudflare (C2) のものです。1 つの state にどれがあっても構いません。
- 宣言は、リージョン、ゾーン、Direct Connect のロケーション、`Internet`、リソースの順に書きます。`label` が先頭で、`terraform` が最後です。リソースのない宣言 (宛先の CIDR のネットワーク、state にない相手の VPC、Cloud SQL の HA のメンバー) は、`terraform` を持ちません。宛先の CIDR のネットワークは `cidr` を持ちます。VPC ネットワークとグローバルのロードバランサーは `in` を持たず、グローバルのロードバランサーは `scope: "global"` を持ちます。Cloudflare の宣言は AWS と Google Cloud のあとで、ゾーンのエッジのロールと、state にないオリジンのコンポーネントは `terraform` を持ちません。state にないオリジンは `address` を持ちます。その後に、AWS のセキュリティグループの `Firewall` (state の順)、Google Cloud のファイアウォール規則の `Firewall` (state の順)、ネットワークの暗黙の拒否の `Firewall` (state のネットワークの順)、規則が許す外部の発信元のコンポーネント (CIDR の文字列の順、両方のクラウドで共有) が、ファイルの最後の宣言として続きます ([compromise.md](./compromise.md#生成)、[S2b](./compromise.md#s2b-の生成))。部品の `guardedBy`、`forwardsTo`、`keepsSource`、`passthrough` は `fulfils` の前です。
- 末尾は、写さなかった経路などの `// note:` の行と、対応表にない管理対象のリソースと Cloudflare がプロキシしない DNS レコードの `// not modeled:` の行です。Cloudflare の `// note:` は、AWS と Google Cloud のあとです。S2a の `// note:` (セキュリティグループとリスナー) は、そのさらにあとで、S2b の `// note:` (転送ルール、ファイアウォール規則、インスタンス、テンプレートに当たる規則) が最後です。
- 標準出力のほかに何も出しません。同じ state からは、同じバイト列を出します。
- state でない JSON (`plan` の JSON を含む)、読めないファイル、生成の規則が要る属性のない state、末尾が `-<文字>` でない GCP のゾーンの名前は、標準エラー出力に理由を出して終了コード 1 です。標準出力には何も出しません。
- `<state.json>` が `-` なら、標準入力から読みます。1 行目の元の名前は `standard input` です。
- `-o <file>` は、標準出力ではなく `<file>` に書きます。生成が成功したときだけ書くので、失敗しても `<file>` は前のままです。`<file>` があって、空でなく、1 行目が `// generated by infracle import terraform` で始まらなければ、書かずに終了コード 1 です。
- `--check` は `-o` と一緒にだけ使えます。何も書かず、生成したものが `<file>` と 2 行目から先まで同じなら終了コード 0、違うか `<file>` がなければ 1 です。使い方は [terraform-flow.md](./terraform-flow.md) にあります。

## drift

<!-- constrained-by ./terraform.md#食い違いの検査 -->
<!-- constrained-by ./terraform.md#t3-の食い違いの検査 -->
<!-- constrained-by ./cloudflare.md#c2-の食い違いの検査 -->
<!-- constrained-by ./compromise.md#食い違いの検査 -->
<!-- constrained-by ./compromise.md#s2b-の食い違いの検査 -->

`infracle drift <path> <state.json>` は、`terraform` の項目を持つ宣言について、モデルと state の食い違いを出します。`<path>` は `.infra` ファイル、またはディレクトリです。比べる項目と診断の意味は [terraform.md](./terraform.md#食い違いの検査) にあります。

```text
bounds: declarations with a `terraform` address, compared on in, partOf, attaches, between, the routes the state proves and the zones and attachments of a role's parts; no figure is read
samples/terraform/generated.infra:14:7: error[DriftMissing]: `NatGatewayNatA` writes terraform `aws_nat_gateway.nat["a"]`, which the state does not have
```

- `resistsCompromise` を持つモデルだけ、ファイアウォールの `allowsAll` と `allows`、部品の `guardedBy`、ロードバランサーと転送ルールの `forwardsTo`、`keepsSource`、`passthrough` も比べ、どの宣言も書かないセキュリティグループと有効な受信の許可の規則を `DriftUnmodeled` にします ([compromise.md](./compromise.md#食い違いの検査)、[S2b](./compromise.md#s2b-の食い違いの検査))。state の規則が `Firewall` にならない (無効、拒否、外向き) のに、モデルが `Firewall` に書いたものは `DriftKind` です。持たないモデルでは、`terraform` を持つファイアウォールは、state にあるかだけを比べます。`bounds:` 行はどちらも同じです。
- 先頭は `bounds:` 行です。次に、`check` の診断 (モデルのエラーと警告) が続きます。モデルにエラーがあれば、診断を出して終了コード 1 で終わります。食い違いは比べません。
- そのあとに、食い違いの診断が続きます。`DriftMissing`、`DriftMismatch`、`DriftKind` は、宣言の位置 (`path:line:col`) を付けたエラーで、ソース順です。宣言ごとに 1 つです。`DriftKind` は、生成が属性で選ぶ型の組 (Transit Gateway の Multi-AZ、GCP のインスタンスのマシンファミリー、ロードバランサーの Tier、Cloud SQL の HA のエディション、Cloudflare のゾーンのプラン) で、state の選ぶ型と宣言の型が合わないときにも出します。Cloudflare の DNS レコードを書いたロールについて、state のそのレコードがロールを作らなくなったとき (プロキシをやめたときなど) にも出します。
- `DriftUnmodeled` は警告で、state のリソースに対する診断なので、位置は state のファイルです。形は `<state.json>: warning[DriftUnmodeled]: ...` で、state の順に、エラーの後に並びます。
- 食い違いの診断が 1 つもなければ、空行と `ok` を出して終了コード 0 です。`check` の警告だけでは、終了コードは変わりません。
- 食い違いの診断が 1 つでもあれば、警告だけでも終了コード 1 です。
- 読めない state、`plan` の JSON、読めないモデルは、標準エラー出力に理由を出して終了コード 1 です。
- `<state.json>` が `-` なら、標準入力から読みます。state のファイルに付ける診断は、パスの代わりに `standard input` を付けます。

## lsp

<!-- constrained-by ./lsp.md#範囲 -->

`infracle lsp` は、エディタ向けの言語サーバー (LSP) を標準入出力で動かします。引数はありません。クライアントが `shutdown` と `exit` を送るまで動き、そのまま終了コード 0 で終わります。送る診断は `check` と同じで、定義へ移動、参照の一覧、hover、アウトライン、補完、名前の変更を答え、ディスク上の `.infra` と `MODEL` の変更の通知を読みます。コマンド `infracle.verify` を呼ぶと、`verify` の判定を判定のある行に出します。ふるまいと範囲は [lsp.md](./lsp.md) にあります。

## MODEL

<!-- constrained-by ./lsp.md#モデルの範囲 -->

`MODEL` という名前のファイルは、そのディレクトリを 1 つのモデルとする印です。CLI、言語サーバー、`scripts/snap.sh` が、同じこの印を読みます。中身は読みません。置いてあるサンプルの `MODEL` には、ディレクトリの説明を書いています。

- 言語サーバーは、開いたファイルから上へたどって `MODEL` のある最初のディレクトリを探し、その下の `.infra` ファイルを 1 つのモデルとして解決します。ライブラリ (`export interface` を持つファイル) は、`MODEL` の下にあっても、先にファイル 1 つで解決します。
- `scripts/snap.sh` は、`MODEL` のあるディレクトリを 1 つの対象として、それ以外の `.infra` ファイルを 1 つずつの対象として、サンプルを走らせます。
- CLI は、`MODEL` のあるディレクトリだけを 1 つのモデルとして読みます。`MODEL` のないディレクトリを渡すと、読まずに `error: <dir> has no MODEL file: ...` を出し、終了コード 1 で終わります。`samples/checkout/` のように、同じ設計の変種 (それぞれが独立したモデル) を並べたディレクトリを、1 つのモデルと取り違えないためです。変種はファイルを 1 つずつ渡します。
- モデルのディレクトリの下に、自分の `MODEL` を持つディレクトリがあれば、それは別のモデルです。外のモデルはその下のファイルを読みません。言語サーバーが、ファイルの属するモデルを最も近い `MODEL` で決めるのと同じです。両者は同じ関数 (`infracle_lsp::workspace::model_files`) でファイルを集めます。
- ファイルを集めるときは、シンボリックリンクをたどります。モデルの外のディレクトリへのリンクも、その下のファイルをメンバーとして読みます。
  - 今たどっているディレクトリか、その上のディレクトリを指すリンクは、たどりません。その下には今のディレクトリがあり、たどると同じディレクトリを読み続けるからです。読まなかったことは報告しません。
  - 2 つのパスで同じファイルに着いたら、パスの順で最初のものとして 1 回だけ読みます。
