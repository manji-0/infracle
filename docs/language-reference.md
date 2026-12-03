# infracle 言語リファレンス

<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->

この文書は `.infra` ファイルの構文と、検査器が各要素に与える意味を定めます。設計の理由は [design.md](./design.md) にあります。コマンドの使い方は [cli-reference.md](./cli-reference.md) にあります。

## ファイル

1 つの `.infra` ファイルは、宣言とアサーションの述語を並べたものです。空白と改行に意味はありません。`//` から行末まではコメントです。

- 識別子は ASCII の英数字と `_` で、英字か `_` で始まります。名前空間は 1 つで、kind が違っても同じ名前は宣言できません。
- 文字列は `"` で囲みます。改行は含められません。日本語を書けます。
- 数値は `99.95` のような十進数です。符号と指数は使えません。
- 時間は `45m` のように、数値の直後に単位 (`s`、`m`、`h`、`d`) を空白なしで続けた 1 語です。[節の値の型](#節)に書きます。

`module a.b` はファイルにつき 1 つまで書けます。`import <module>` は組み込みモジュールを読み込みます。[`import`](#import-と組み込みモジュール) に書きます。複数ファイルのモデルは、ディレクトリを渡して読み込みます。ディレクトリ内の `.infra` ファイルは、パスの順に 1 つのモデルへ結合されます。別ファイルの名前を参照するには、同じディレクトリに置きます。

## 宣言

宣言の形は `<kind> <Id> "Label" [clause value]...` です。節は何個でも並べられ、複数行にまたがれます。同じ節を 2 回書くとエラーです。関係は、主語になる宣言の[関係の節](#関係の節)で書きます。

| kind | 何か | 節 |
|---|---|---|
| `domain` | 障害ドメイン。基本事象になる | `level`, `estimate`, `mtbf`, `mttr`, `max_repair`, `description`, `in` |
| `component` | 配置されるインフラ要素。基本事象になる | `type`, `scope`, `sla`, `estimate`, `mtbf`, `mttr`, `max_repair`, `backup_interval`, `max_restore`, `retention`, `description`, `in`, `fulfils`, `requires`, `backs_up` |
| `role` | コンポーネント群が果たす役割 | `needs`, `mode`, `switchover`, `sla`, `fencing`, `replication`, `max_lag`, `description`, `requires` |
| `service` | 利用者に見える機能 | `slo`, `window`, `rto`, `rpo`, `max_outages`, `description`, `requires` |
| `scenario` | 名前付きの障害集合 | `max_detection`, `description`, `fails`, `destroys`, `corrupts` |
| `profile` | ノードの値を 1 か所にまとめた定義。ノードではない | `of`、`source`、`as_of`、`of` の kind の値の節 (`description` と関係の節を除く) |

`domain`、`component`、`role` は、表の節に加えて `from` を書けます。kind にない名前は `UnknownKind` です。kind に許されない節は `UnknownClause` です。

`property` は宣言の kind ではありません。`property <Id> "Label"` の次に形を 1 つ書く文で、[性質](#性質)に書きます。性質の Id も同じ名前空間にあります。

### 節

| 節 | 値の型 | 意味 | 既定 |
|---|---|---|---|
| `level` | 語 | ドメインの階層名。`tolerates(...).over(level)` と性質の `.over(level)` が読む。`partition` は分断のために予約されていて、使えない | なし |
| `type` | 語 | コンポーネントの種別。計算は読まない | なし |
| `scope` | `global` または `external` | ドメインに置かないことが意図どおりであると示す。`UnplacedComponent` を抑える | なし |
| `sla` | 百分率 | ベンダー契約の稼働率。`--basis sla` の入力 | なし |
| `estimate` | 百分率 | 稼働確率の見積もり。`--basis estimate` の入力 | なし |
| `mtbf` | 時間 | 平均故障間隔。0 より大きい | なし |
| `mttr` | 時間 | 平均復旧時間。0 以上。稼働率の計算に使う | なし |
| `max_repair` | 時間 | 故障してから稼働に戻るまでの時間の上限。0 以上。`meets_rto` だけが読む。自分で修理を約束できない事象 (クラウドのゾーン、マネージドサービス) には書かない | なし |
| `needs` | 1 以上の整数 | 稼働に必要なメンバー数。`mode failover` のロールでは 1 でなければならない | 1 |
| `mode` | `failover` | ロールの冗長方式。`failover` のとき `primary` を付けたメンバーと `switchover` が要る | なし |
| `switchover` | 時間 | プライマリの停止を検知してからスタンバイが書き込みを受けるまでの時間の上限。プライマリの故障ごとに起きる停止の長さとして `avail` のフェイルオーバー項が使い、`meets_rto` の復旧時刻も使う | なし |
| `fencing` | `on` または `off` | 昇格のとき、分断で見えない古いプライマリも確実に止められるか。`mode failover` のロールにだけ書ける。`on` と書いてよいのは、止める指示が分断された同じネットワークを通らない場合だけ | `off` |
| `replication` | `sync`、`async`、`none` | ロールがデータを持つことと、メンバー間の複製の方式。`mode failover` のロールか、メンバーが 1 つのロールにだけ書ける。メンバーが 1 つなら `none` だけ。違反は `InvalidClause`。`meets_rpo` だけが読む | なし |
| `max_lag` | 時間 | `replication async` の複製の遅れの上限。0 以上。`async` に `max_lag` がなければ `MaxLagMissing`。`async` でないロール (`replication` のないロールを含む) の `max_lag` は `InvalidClause` | なし |
| `backup_interval` | 時間 | バックアップを取る間隔の上限。0 以上。`backs_up` の節を持つコンポーネントに要る。なければ `BackupIntervalMissing` | なし |
| `max_restore` | 時間 | バックアップが稼働してから、ロールのデータを戻し終えるまでの時間の上限。0 以上。`meets_rto` だけが読む。ない場合は上限のない事象として数える | なし |
| `retention` | 時間 | バックアップを消さずに残す時間の下限。0 以上。`corrupts` されるロールの `backs_up` のコンポーネントに要る。なければ `RetentionMissing`。`meets_rpo` と `meets_rto` が、破損したロールのバックアップを使えるかの判定に読む。計算は [corruption.md](./corruption.md#使えるバックアップ) | なし |
| `max_detection` | 時間 | 破損が起きてから気づくまでの時間の上限。0 以上。`corrupts` を持つシナリオに要る。なければ `DetectionMissing`。`corrupts` のないシナリオに書くと `InvalidClause` | なし |
| `slo` | 百分率 | サービスの目標稼働率 | なし |
| `window` | 時間 | SLO の計測期間。0 より大きい | `30d` |
| `rto` | 時間 | 復旧時間の目標。0 以上。`meets_rto` が比べる | なし |
| `rpo` | 時間 | データ損失の目標。0 以上。`meets_rpo` が比べる | なし |
| `max_outages` | 数値 | 年あたりの停止回数の上限。0 より大きい。小数も書ける (`0.5`)。`avail` と `verify` が、停止の回数 `F + F_sw` と比べる。計算は [outage.md](./outage.md) | なし |
| `description` | 文字列 | 説明。検査は読まない | なし |
| `of` | `component`、`role`、`domain` | `profile` だけ。プロファイルが値を渡せる宣言の kind。必須 | なし |
| `from` | プロファイルの名前 | `domain`、`component`、`role` だけ。プロファイルの節を受け継ぐ | なし |
| `source` | 文字列 | `profile` だけ。値の出典。検査は読まない | なし |
| `as_of` | `"2026-12-03"` の形の日付の文字列 | `profile` だけ。出典を確かめた日。検査は読まない | なし |

値の型は次のとおりです。

- 百分率は `99.95` のような数値で、0 以上 100 以下です。百分率の文字列は、浮動小数点を経由せず有理数へ直接変換します。
- 時間は `45m` のように、数値の直後に単位を続けて書きます。単位は `s` (秒)、`m` (分)、`h` (時間)、`d` (日) で、`1.5h` のような小数も書けます。引用符は付けません。引用符で囲んだ時間は `InvalidClause` で、引用符を外すよう促します。
- 語は識別子です。`level` と `type` は文字列でも書けます。
- プロファイルの名前は、識別子か、`aws.RdsMultiAz` のようにモジュール名を付けた修飾名です。

型に合わない値は `InvalidClause` です。

### 稼働確率の決まり方

基本事象の稼働確率は基底ごとに決まります。

- `estimate` 基底では、`estimate` があればそれを使います。なければ `mtbf` と `mttr` が両方あるときに `mtbf / (mtbf + mttr)` を使います。どちらもなければ、確率はありません。
- `sla` 基底では、`sla` だけを使います。`domain` は `sla` を持てないので、`sla` 基底で構造関数に残った `domain` は確率を持ちません。

確率のない基本事象が稼働率の台にあるとき、その稼働率は `not decided` です。1.0 とみなしません。

## プロファイル

<!-- derived-from ./presets.md#言語への追加 -->

プロファイルは、同じ値を持つノードが共有する値の定義です。

```text
profile SmallVm "社内標準の VM" of component
  type vm  sla 99.5  mtbf 720h  mttr 45m
  source "社内運用記録 2026 上期"  as_of "2026-07-01"

component Db1 "DB (1a)" from SmallVm  mtbf 2000h
```

- `of` は必須です。`of` の kind が持つ値の節から `description` を除いたものと、`source`、`as_of` を書けます。関係の節は書けません。ない節は `UnknownClause`、`of` がないか kind が違うときは `InvalidClause` です。
- `from` を持つ宣言の節は、プロファイルの節に宣言自身の節を重ねたものです。両方にある節は宣言の値を使います。`source` と `as_of` は渡しません。
- プロファイルから受け継いだ値の誤りは、`from` の値の位置で報告します。どの宣言からも参照されないプロファイルは、プロファイルの位置で報告します。
- プロファイルの kind と宣言の kind が違うと `WrongKind` です。名前がなければ `UnknownReference` です。
- プロファイルはノードではありません。基本事象にならず、構造関数にも、`OrphanComponent` などの診断にも現れません。述語の引数にもできません。
- プロファイルの Id は、他の宣言と同じ名前空間にあります。重なると `DuplicateDeclaration` です。
- `profile` に `from` は書けません (`UnknownClause`)。

### `import` と組み込みモジュール

`import aws` は、組み込みモジュール `aws` のプロファイルを `aws.<Id>` の名前で参照できるようにします。

- 組み込みモジュールは `aws` と `gcp` です。ほかの名前は `UnknownModule` です。
- `import` の有無はモデル全体で数えます。ディレクトリのどれか 1 つのファイルが `import` すれば、すべてのファイルが参照できます。
- `import` していないモジュールの修飾名は `UnknownReference` で、`import <module>` の追加を促します。
- 組み込みモジュールの Id は修飾名でだけ参照でき、モデルの名前空間には入りません。
- `import` のないモデルは、組み込みモジュールを読みません。
- 組み込みモジュールが持てるのは `module` と `profile` だけです。診断のパスは `<builtin>/<module>.infra` です。
- 組み込みプロファイルの一覧は [`infracle presets`](./cli-reference.md#presets) が出します。値の方針は [presets.md](./presets.md) にあります。

## 関係の節

関係は、主語になる宣言の節で書きます。値は `,` で区切った名前の並びです。

| 節 | 付く kind | 値 | 意味 |
|---|---|---|---|
| `in` | `domain` | ドメインの並び | 並びのドメインに含まれる。複数書くと、すべてが稼働していることが要る |
| `in` | `component` | ドメインの並び | コンポーネントはドメインに置かれる。複数書くと、すべてが稼働していることが要る |
| `fulfils` | `component` | ロールの並び。項目に `primary` を付けられる | コンポーネントはロールのメンバー |
| `requires` | `component`、`role`、`service` | ロールの並び。項目に `soft` を付けられる | 主語は並びのロールが稼働しないと稼働しない |
| `backs_up` | `component` | ロールの並び | コンポーネントがロールのバックアップを保存する。コンポーネントに `backup_interval`、ロールに `replication` が要る。ロールに `replication` がなければ `InvalidClause`。ロールのメンバーではないので、`OrphanComponent` にならない |
| `fails` | `scenario` | ドメインかコンポーネントの並び | シナリオで故障する基本事象 |
| `destroys` | `scenario` | ドメインかコンポーネントの並び | シナリオでデータが失われる基本事象。止まることも含むので、`fails` と同じ事象を止める。ドメインなら、`in` をたどって置かれたすべてのコンポーネントのデータが失われる |
| `corrupts` | `scenario` | ロールの並び | シナリオで、ロールのデータが論理的に壊れる。バックアップからしか戻せない。ロールに `replication` が要り、なければ `InvalidClause`。シナリオに `max_detection` が要る。計算は [corruption.md](./corruption.md) |

```text
component Db1 "RDS primary (1a)"  type rdbms  in Az1  fulfils Database primary
role AppTier "注文 API"  requires Database, Session soft
service Checkout "注文確定"  requires Resolve, Ingress, AppTier, Database, Payment
scenario LoseAz1 "1a 全断"  fails Az1
```

- 並びの項目の後ろに、語を付けられます。`fulfils Database primary` はそのコンポーネントを `Database` の現用系にし、`requires Session soft` は依存が止まっても主語が止まらず縮退するようにします。付けられる語は、`fulfils` では `primary`、`requires` では `soft` だけです。ほかの語は、次の節の名前として読みます。
- `,` の並びを書けるのは関係の節だけです。値の節 (`sla 99.9, 99.5` など) に `,` を書くと `Syntax` です。
- 同じ節を 2 回書くと `InvalidClause` です。並びにまとめます。同じ並びに同じ名前を 2 回書くと、2 つ目の名前の位置で `InvalidClause` です。
- 並びの名前は、ほかの宣言と同じく、前方参照も別ファイルへの参照もできます。名前がなければ `UnknownReference`、kind が違えば `WrongKind` で、どちらも並びのその名前の位置で報告します。
- 節がその kind に許されなければ `UnknownClause` です。プロファイルには関係の節を書けません。プロファイルは値の定義で、構成ではないからです。
- ロールのメンバーの順序は、`fulfils` を書いたコンポーネントの宣言の順序です。`backs_up` のコンポーネントの順序も同じです。複数のファイルにまたがるときは、ファイルのパスの順、ファイル内の宣言の順です。
- `primary` を付けたメンバーは、`mode failover` のロールに 1 つ要ります。`PrimaryMissing` と `PrimaryAmbiguous` の規則は、これまでと同じです。

## 述語

述語は `name(A, B)` の形で、チェーンメソッド `.method(...)` を後ろに付けられます。アサーションだけが述語です。引数は宣言済みの識別子です。引数の数が違うと `BadArity`、宣言のない名前は `UnknownReference`、kind の合わない名前は `WrongKind` です。

| 述語 | シグネチャ | 意味 |
|---|---|---|
| `survives` | `(Service, Scenario)` | シナリオの下でサービスが稼働する、というアサーション |
| `tolerates` | `(Service, n)` | 任意の n 個以下の基本事象の故障でサービスが稼働する、というアサーション |
| `meets_rto` | `(Service, Scenario)` | シナリオの事象が時刻 0 に同時に壊れたあと、サービスが `rto` 以内に戻る、というアサーション。サービスに `rto` がなければ `InvalidClause` |
| `meets_rpo` | `(Service, Scenario)` | シナリオで失うデータの時間幅が `rpo` 以内、というアサーション。サービスに `rpo` がなければ `InvalidClause`。サービスが hard 依存でたどれる `replication` 付きのロールがなければ `not decided` (`NoDataRole`)。計算は [rpo.md](./rpo.md) |

名前のない述語は `UnknownPredicate` です。関係の述語だった `within`、`placed`、`fulfils`、`requires`、`fails`、`destroys`、`corrupts`、`backs_up` を述語の形で書いても `UnknownPredicate` で、メッセージが置き換え先の節を示します。

### チェーンメソッド

| メソッド | 付く述語 | 意味 |
|---|---|---|
| `.over(level)` | `tolerates` | `level` を持つドメインの故障だけを数える |

述語にないメソッドは `UnknownMethod` です。`.over(level)` の `level` を宣言するドメインがなければ `UnknownReference` です。

## 稼働の条件

<!-- constrained-by ./corruption.md#他の検査が読むもの -->

構造関数は、故障した基本事象の集合から各ノードの稼働を決めます。

| ノード | 稼働する条件 |
|---|---|
| `domain` | 自身が故障しておらず、`in` の親がすべて稼働している |
| `component` | 自身が故障しておらず、`in` のドメインがすべて稼働し、`requires` する hard 依存のロールがすべて稼働している |
| `role` | メンバーのうち `needs` 個以上が稼働し、`requires` する hard 依存のロールがすべて稼働している |
| `service` | `requires` する hard 依存のロールがすべて稼働している |

`sla` 基底では、`sla` を持つコンポーネントとロールが 1 つの基本事象になります。その配置とメンバーは構造関数から外れます。`requires` の先は外れません。契約の下限を独立に組み合わせた値なので、契約をまたぐゾーンの共有は見えません。

`sla` 基底で、アサーションが故障させる事象がこの畳み込みで隠れているときの判定は、`not decided` で、理由は `VacuousUnderSla` です。隠れた事象とは、サービスの回路にある `sla` ノードが覆う配置先のドメインと、覆うロールのメンバー (とそのメンバーの `requires` 先) です。事象が別の経路で回路に残っていても、契約が覆うノードへの影響は見えないので、隠れたものとして数えます。

- `survives(S, Sc)` は、`Sc` が故障させる事象に隠れたものが 1 つでもあるときに当たります。
- `tolerates(S, n).over(level)` は、`level` を持つドメインに隠れたものが 1 つでもあるときに当たります。
- `.over` のない `tolerates(S, n)` は、隠れた事象が 1 つでもあれば当たります。
- どちらの基底でもサービスの台に入らない事象は、隠れたことになりません。その事象を故障させるシナリオは `VacuousScenario` の対象です。
- 隠れた事象があるとき、残った回路が `unmet` を示す場合も `not decided` です。
- `estimate` 基底と性質の検査では起きません。

メッセージは `VacuousUnderSla: Az1 absorbed by App1, NatA` の形で、隠れた事象と、それを覆うノードを名前順に並べます。

`survives` の結果は 3 値です。

| 結果 | 条件 | アサーション |
|---|---|---|
| `up` | soft 依存も hard とみなした構造関数が真 | met |
| `degraded` | hard 依存だけの構造関数が真で、`up` ではない | met |
| `down` | hard 依存だけの構造関数が偽 | unmet |

シナリオに `corrupts` があると、破損したロールのすべてのメンバーは、気づいた時刻 0 に止まったものとして、`fails` の事象に加えて判定します。`replication none` のスタンバイも止まります。代わりに出せるデータを持たないからです。`meets_rto` も、すべてのメンバーを復元まで待たせるので、2 つの検査は食い違いません。破損は気づくまで動いているように見えますが、気づいて書き込みを止めたあとは、そのメンバーを使えないからです。詳細は [corruption.md](./corruption.md#他の検査が読むもの) です。

`tolerates(S, n)` は、大きさ n 以下の最小カットセットがないときに met です。`.over(level)` を付けると、`level` を持つドメインだけを故障させ、他の基本事象は稼働したままにします。n は `--max-cut` と無関係に、n まで探索します。

## 復旧時間

<!-- constrained-by ./rto.md#復旧時刻の計算 -->
<!-- constrained-by ./corruption.md#復旧時刻の計算 -->

`meets_rto(S, Sc)` は、`Sc` の事象が時刻 0 に同時に壊れてから、サービスが戻るまでの時間 `T` を `rto` と比べます。計算と判定の根拠は [rto.md](./rto.md) です。

各ノードの `T` は、依存をたどって決まります。故障していない事象の `T` は 0、故障した事象の `T` は `max_repair` です。

| ノード | `T` |
|---|---|
| `domain` | 自身、`in` の親のうち最大 |
| `component` | 自身、`in` のドメイン、hard 依存のロールのうち最大 |
| `role` (k-of-n) | メンバーの `T` の k 番目に小さい値と、hard 依存のロールの `T` のうち最大 |
| `role` (`mode failover`) | `min(T(primary), min(T(standby) + switchover))` と、hard 依存のロールの `T` のうち最大 |
| `service` | hard 依存のロールの `T` のうち最大 |

- soft 依存は数えません。縮退して動いていれば、戻ったとみなします。
- `replication` を持つロールのデータを持つメンバーがすべて `destroys` で失われると、そのロールのメンバーの `T` は、`max(T, 復元の時刻)` になります。復元の時刻は、失われていないバックアップ `B` の `T(B) + max_restore(B)` のうち最小で、バックアップがなければ戻りません。データが残るメンバーが 1 つでもあれば、変わりません。詳細は [rto.md](./rto.md#データを失ったあとの復旧) です。
- シナリオが `corrupts` するロールのメンバーの `T` も、`max(T, 復元の時刻)` になります。データが残るメンバーがあっても同じです。破損は複製を通ってすべてのメンバーに伝わるからです。復元の時刻の最小を取るバックアップは、使えるものだけです。使えるとは、`destroys` で失われておらず、`retention >= backup_interval + max_detection` を満たすことです。時刻 0 は破損に気づいた時刻なので、気づくまでの時間は復旧時間に入りません。使えるバックアップがなければ戻りません。詳細は [corruption.md](./corruption.md#復旧時刻の計算) です。
- 構造は `estimate` 基底のものを読みます。`--basis` に関係せず、`VacuousUnderSla` も起きません。
- 数は時間の型の有理数で、丸めません。

`max_repair` のない事象と、`max_restore` のない復元元のバックアップは、2 通りに数えます。

- `T_bound`: 戻らないとみなす。
- `T_free`: 時刻 0 に戻るとみなす。

| 条件 | 判定 |
|---|---|
| `T_bound <= rto` | met |
| `T_free > rto` | unmet |
| それ以外 | `not decided`。理由は `RepairUnbounded` で、判定が修理を待つ事象を名前順に出す |

判定が修理を待つ事象とは、ほかの `max_repair` のない事象の戻る側と戻らない側の分け方をうまく選ぶと、その事象を戻らない側から戻る側へ動かすだけで、`T > rto` が `T <= rto` に変わる事象です。分け方を試すのは 12 個までです。それを超えるときは、`max_repair` のない故障事象と `max_restore` のないバックアップをすべて出します。

## 性質

<!-- constrained-by ./temporal.md#遷移系 -->
<!-- constrained-by ./temporal.md#言語への追加 -->

性質は、障害、修理、フェイルオーバーの順序に対する問いです。`property <Id> "Label"` の次に、形を 1 つ書きます。形とチェーンは複数行にまたがれます。

```text
property NoSplitBrain "注文 DB の書き込み先は常に 1 つ"
  single_active(Database)

property CheckoutSelfHeals "1 ゾーンの障害は修理なしで戻る"
  recovers(Checkout).over(zone).faults(1)

property ZonesStand "1 回の障害で両方のゾーンは落ちない"
  always(up(Az1) or up(Az2))
```

| 形 | 引数 | 意味 | 種類 |
|---|---|---|---|
| `single_active(Role)` | `mode failover` のロール | どの到達可能な状態でも、自分が現用系だと信じていて、稼働中のメンバーは 1 つ以下。分断で見えないメンバーも数える | 安全性 |
| `always(expr)` | 条件 | どの到達可能な状態でも `expr` が真 | 安全性 |
| `recovers(Node)` | `domain`、`component`、`role`、`service` | `Node` が停止している状態から、修理なしで、必ず `Node` が稼働する状態に至る | 活性 |

`expr` は `up(Node)`、`down(Node)`、`not`、`and`、`or`、括弧で書きます。`not` が最も強く、次に `and`、最後に `or` の順に結合します。`up(Node)` と `down(Node)` の `Node` は、`domain`、`component`、`role`、`service` のいずれかです。

| チェーンメソッド | 付く形 | 意味 | 既定 |
|---|---|---|---|
| `.faults(n)` | すべて | 起きる故障の数を n 以下にする | `--faults` の値 |
| `.over(level)` | すべて | 故障を、その `level` を持つドメインに限る。`.over(partition)` は、監視系からメンバーが見えなくなる事象 `Isolate:m` だけに限る | すべての基本事象と分断事象 |

同じメソッドを 2 度書くと `InvalidClause` です。形にないメソッドは `UnknownMethod` です。`.without(repair)` もこれにあたります。

`recovers` は、フェイルオーバーだけで戻るかを問います。修理は公平とみなしません。故障の数に上限があるので、修理を公平とすると、どのノードもいずれ修理されて戻ります。そのため、ほとんどのモデルで `recovers` が成り立ち、冗長性の有無を見分けられなくなります。修理が起きない振る舞いも反例になります。`.over(level)` の `level` を宣言するドメインがなければ `UnknownReference` です。`single_active` の引数が `mode failover` でないロールなら `WrongKind` です。

性質の検査は、`--basis` に関係なく `estimate` 基底の構造を読み、soft 依存を数えません。`sla` 基底は契約を持つロールを 1 つの基本事象に畳むので、フェイルオーバーの状態を持てないからです。数値の欠けは性質の判定に影響しません。判定の定義は [temporal.md](./temporal.md) にあります。

## 診断

診断は `path:line:col: severity[Code]: message` の形で出ます。エラーが 1 つでもあると、`avail`、`cuts`、`verify` は数値を計算せず、終了コード 1 で止まります。

| コード | 重さ | 条件 |
|---|---|---|
| `Syntax` | エラー | 字句または構文の誤り。値の節に書いた `,`、名前のない関係の節、`,` の後ろの名前の欠けを含む。次の行頭から読み直し、続きの誤りも報告する |
| `UnknownKind` | エラー | 宣言の kind が 6 つ (`profile` を含む) のどれでもない。組み込みモジュールに `profile` 以外の項目がある |
| `UnknownClause` | エラー | kind に許されない節 |
| `InvalidClause` | エラー | 節の値が型に合わない、プロファイルの `of` がない、または `as_of` が日付でない、節が重複している、`mode failover` でないロールの `fencing`、`partition` というレベル名、`rto` のないサービスへの `meets_rto`、`rpo` のないサービスへの `meets_rpo`、`mode failover` でも単一メンバーでもないロールの `replication`、単一メンバーのロールの `none` 以外の `replication`、`replication async` でないロールの `max_lag`、`replication` のないロールへの `backs_up` または `corrupts`、`corrupts` のないシナリオの `max_detection`、関係の節の並びの中の重複、引用符で囲んだ時間 |
| `UnknownPredicate` | エラー | 述語の名前がない。性質の形の名前を `property` なしで書いた場合と、節になった関係の述語 (`within`、`placed`、`fulfils`、`requires`、`fails`、`destroys`、`corrupts`、`backs_up`) を含む。後者は置き換え先の節を示す |
| `UnknownMethod` | エラー | 述語にないチェーンメソッド |
| `UnknownReference` | エラー | 宣言のない名前 (関係の節の並びの名前を含む)、宣言のない `level`、`import` していないモジュールの修飾名 |
| `UnknownModule` | エラー | `import` が組み込みモジュールにない名前を指す |
| `WrongKind` | エラー | 引数、または関係の節の並びの名前の kind が合わない |
| `BadArity` | エラー | 引数の数が合わない |
| `DuplicateDeclaration` | エラー | 同じ名前を 2 度宣言した。ファイルをまたぐ場合も含む |
| `RequiresCycle` | エラー | `requires`、メンバー、`in` をたどる依存の閉路。`A -> B -> A` と経路を出す |
| `WithinCycle` | エラー | ドメインの `in` だけの閉路 |
| `RoleUnderfilled` | エラー | `needs` がメンバー数を超えるロール |
| `PrimaryMissing` | エラー | `mode failover` なのに `primary` を付けたメンバーがないロール |
| `PrimaryAmbiguous` | エラー | `primary` を付けたメンバーが 2 つ以上あるロール |
| `SwitchoverMissing` | エラー | `mode failover` なのに `switchover` がないロール |
| `FailoverNeedsOne` | エラー | `mode failover` なのに `needs` が 1 でないロール |
| `MaxLagMissing` | エラー | `replication async` なのに `max_lag` がないロール |
| `BackupIntervalMissing` | エラー | `backs_up` の節を持つコンポーネントに `backup_interval` がない。節ごとに 1 回 |
| `DetectionMissing` | エラー | `corrupts` の節を持つのに `max_detection` がないシナリオ |
| `RetentionMissing` | エラー | `corrupts` されるロールを `backs_up` するのに `retention` がないコンポーネント。コンポーネントごとに 1 つ出す |
| `UnplacedComponent` | 警告 | どのドメインにも置かれず、`scope` も持たないコンポーネント |
| `OrphanComponent` | 警告 | どのロールにも属さず、`backs_up` もしないコンポーネント |
| `UnusedBackupClause` | 警告 | `backup_interval`、`max_restore`、`retention` のどれかを持つのに、どのロールも `backs_up` しないコンポーネント。どの検査もその節を読まない |
| `VacuousScenario` | 警告 | どのサービスの台にも当たる基本事象を持たないシナリオ |

`VacuousScenario` は基底によらず、soft 依存を含めた構造で判定します。`corrupts` のロールのすべてのメンバーは、`survives` と同じく、止まる事象として数えます。エラーがあるときは判定しません。

## `// expect` ヘッダ

サンプルは先頭行に、期待する判定を書きます。

```text
// expect: slo Checkout met; outages Checkout met; tolerates(Checkout, 1).over(zone) met; survives(Checkout, LoseAz1) met
```

項目は `; ` で区切り、各項目は `<検査> <判定>` です。検査は `slo <Service>`、`outages <Service>` (`max_outages` の判定)、`survives(S, Sc)`、`tolerates(S, n)` (`.over(level)` 付きも可)、`meets_rto(S, Sc)`、`meets_rpo(S, Sc)`、`property <Id>` のいずれかです。判定は `met`、`unmet`、`notdecided` のいずれかです。照合は既定の基底で `infracle verify` を実行して行います。`crates/infracle-cli/tests/samples.rs` が全サンプルで照合します。
