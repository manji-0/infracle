# インフラ設計の主要指標と検証の範囲

<!-- constrained-by ./design.md#意味論の核-基本事象と構造関数 -->
<!-- constrained-by ./design.md#範囲外 -->

この文書は、インフラの設計レビューで使う主要な指標を挙げ、それぞれを infracle のモデルでどこまで検証できるかを定めます。足りない指標は、段階に分けて言語と検査に加えます。

## 目標

設計レビューでは、次の問いに数値か判定で答える必要があります。目標は、これらにモデルから答えられるようにすることです。

- どれだけ止まるか (稼働率、停止の回数と長さ)
- 何が壊れると止まるか (単一障害点、冗長度、影響範囲)
- 壊れたらどれだけで戻るか (RTO)
- 壊れたらどれだけのデータを失うか (RPO)
- 誤った書き込みで壊れたデータを、バックアップから戻せるか (論理的な破損と保持期間)
- どこに手を入れると最も効くか (重要度)

一覧は、障害の組み合わせから決まる信頼性の指標に絞っています。非機能要求の一覧にある性能、拡張性、コストは、[範囲に入れない指標](#範囲に入れない指標)に理由を書きます。

## 指標と現状

| 指標 | 問い | 現状 | 段階 |
|---|---|---|---|
| 稼働率と SLO | 想定稼働率は SLO を満たすか | `avail`。両方の基底で計算し、SLO を判定する | 済 (P1) |
| エラーバジェット | 想定停止時間は SLO の許容時間に収まるか | `avail` が期待停止時間と許容時間を出す | 済 (P1) |
| 単一障害点と冗長度 | 何個壊れると止まるか。1 個で止まる部品はどれか | `cuts`、`tolerates(S, n)` | 済 (P1) |
| ゾーン、リージョン障害への耐性 | 指定した障害で止まるか | `survives`、`tolerates(S, n).over("level")` | 済 (P1) |
| フェイルオーバーの正しさ | 書き込み先が 2 つにならないか。修理なしで戻るか | `singleActive`、`recovers`、`always` | 済 (P3) |
| 容量の縮退 | 冗長を失ったとき、動いてはいるが余裕がない状態を区別できるか | 設計済み。実装は必要になったとき | P4 |
| 影響範囲 | ある部品が壊れると、どのサービスが止まり、どれが縮退するか | `impact` が、基本事象ごとに止まるサービスと縮退するサービスを出す | 済 (P7) |
| 重要度 | どの部品の改善が稼働率に最も効くか | `impact` が、サービスごとに Birnbaum 重要度、改善したときの利得、フェイルオーバー項の寄与を出す | 済 (P7) |
| 停止の頻度と長さ | 年に何回止まり、1 回あたり平均何分止まるか | `avail` が、年あたりの停止回数、平均の長さ、構造と切り替えの内訳を出し、`maxOutages` と比べる | 済 (P8) |
| RTO | 指定した障害から、どれだけの時間で戻るか | `meetsRto(S, Sc)` が、`maxRepair`、`maxRestore`、`switchover` から復旧時刻を求め、`Service` の `rto` と比べる | 済 (P9) |
| RPO | 指定した障害で、どれだけの時間分のデータを失うか | `meetsRpo(S, Sc)` が、`replication`、`maxLag`、`backupInterval` と `destroys` の項目から損失を求め、`Service` の `rpo` と比べる | 済 (P10) |
| 論理的な破損と保持期間 | 誤った書き込みで壊れたデータを戻せるか。失うデータと戻る時間はどれだけか | `corrupts`、`maxDetection`、`retention` の項目が、気づくまで残るバックアップだけを使えるものとし、`meetsRpo` と `meetsRto` が損失と復旧時刻を求める | 済 (P11) |

## 範囲に入れない指標

次の指標は、障害の組み合わせから決まる量ではないので、この言語では扱いません。

- **レイテンシとスループット。** 負荷とキューの模型が要ります。故障の構造関数からは決まりません。
- **コスト。** 部品ごとの値の和で求められますが、検証の対象になる性質を持ちません。必要になったら、出力の列として足すだけにします。
- **連鎖障害、計画停止、ドメイン以外の相関故障。** [design.md](./design.md#範囲外) の「範囲外」のままです。

## 段階ごとの方針

<!-- constrained-by #指標と現状 -->

各段階は、既存の構造関数と BDD の上に作ります。数値が足りないときは `not decided` にし、欠けた数値を推測で埋めません。

### P7 影響範囲と重要度

実装は `crates/infracle-core/src/analysis.rs` の `Analysis::importance` と `Analysis::blast_radius` です。出力の形は [cli-reference.md](./cli-reference.md#impact) にあります。以下の方針に従い、解釈した点は節の終わりの「P7 で解釈した点」に書きます。

- 新しいコマンド `infracle impact` は、基本事象ごとに、それが単独で壊れたときに止まるサービスと縮退するサービスを出します。`survives` を全事象について評価するのと同じです。
- 重要度は Birnbaum 重要度 `I(e) = P(S が稼働 | e が稼働) - P(S が稼働 | e が故障)` です。BDD の上で正確に計算できます。値が大きい事象ほど、その改善が稼働率に効きます。
- 構造関数だけの重要度では、フェイルオーバーの現用系がほぼ 0 になります。スタンバイが代わるからです。実際には、現用系が壊れるたびに `switchover` の分だけ止まります。そのため、`avail` のフェイルオーバー項のうちその事象が起こす分を、重要度の表に別の列として出します。
- `--basis sla` で契約に吸収された事象は、影響範囲も重要度も `not decided` (`VacuousUnderSla`) です。
- 新しい数値は要りません。`avail` が計算できるモデルでは、重要度も計算できます。
- 検証: すべての事象で `A = A(e が故障) + p_e × I(e)` が有理数として成り立ち、`A` が `avail` の値と一致すること。影響範囲が `survives` の総当たりと一致すること。
  - 恒等式は、全サンプルの全サービスの全事象で、両方の基底について `crates/infracle-core/src/analysis.rs` の単体テストが確かめます。
  - 影響範囲は、事象ごとに 1 つの事象だけを `fails` の項目に持つシナリオと `survives` を足したモデルを作り、`impact` の表と照合します。`crates/infracle-cli/tests/impact.rs` です。
  - 重要度は、`prototype/infracle_proto.py` が全状態の列挙で独立に求め、`scripts/gen-oracle.sh` の出力として `crates/infracle-cli/tests/oracle/` に入っています。`verify` の出力と 1 行ずつ照合します。

#### P7 で解釈した点

- **事象の範囲。** 影響範囲の表は、すべての障害ドメインとコンポーネントを行にします。`--basis sla` では、`sla` を持つロールも行にします。契約が 1 つの基本事象に畳むからです。シナリオはロールを故障させられないので、ロールの行は `survives` と照合できません。
- **`--basis sla` の `not decided`。** 吸収の判定は `survives` と同じです。影響範囲は soft 依存を hard とみなした回路で、重要度は hard だけの回路で判定します。事象が回路に残っていても、契約が覆う別の経路があれば吸収されたものとして扱います。回路が事象の影響を少なく見積もるからです。
- **吸収された事象の重要度。** サービスの台に入らない事象も、吸収されたものは重要度の表に行を持ち、`not decided (VacuousUnderSla: ...)` と出します。数値の行の後に、名前順で並べます。
- **ほかの `not decided`。** 稼働率が `not decided` のサービスは、表を出さず、同じ理由の 1 行だけを出します。事象が `mtbf` を持たず、フェイルオーバー項の寄与を出せないときは、その行の `switchover share` 列だけが `not decided (FailoverRateMissing: ...)` になります。`I(e)` と `gain` は出ます。
- **利得。** 事象が完全になったときの利得は `A(e が稼働) - A` です。`I(e) × (1 - p_e)` に等しく、確率の単位で出します。
- **`switchover share`。** `avail` のフェイルオーバー項を、事象ごとの寄与に分けたものです。すべての事象の和が、項に一致します。`I(e)` には含めません。別の列です。
- **終了コード。** 影響範囲か重要度に `not decided` があれば、`avail` と同じく 2 です。`verify` でも同じです。
- **並び。** 重要度は `I(e)` の降順、同値は名前順です。影響範囲は事象の名前順で、サービスの一覧も名前順です。
- **単調性。** 構造関数は単調なので `I(e) ≥ 0` です。単体テストが確かめます。

### P8 停止の頻度と長さ

実装は `crates/infracle-core/src/analysis.rs` の `Analysis::outage_figures` です。設計は [outage.md](./outage.md)、出力の形は [cli-reference.md](./cli-reference.md#出力の形) にあります。解釈した点は節の終わりの「P8 で解釈した点」に書きます。

- サービスの停止頻度は `Σ_e I(e) × w_e` に、フェイルオーバーの切り替えによる停止の回数 `F_sw` を足したものです。`w_e = 1 / (mtbf + mttr)` は事象 `e` の故障の頻度です。事象は稼働中にしか壊れないので、`1 / mtbf` ではありません。平均停止時間は、停止確率を停止頻度で割って求めます。
- 頻度には `mtbf` と `mttr` が要ります。どちらかを持たない事象が台にあれば、頻度は `not decided` (`RateMissing`) です。`estimate` は使いません。
- `Service` の項目 `maxOutages` (年あたりの回数) で、`F + F_sw` の目標を書けます。
- 検証: 停止頻度と平均停止時間の積が、不稼働率 `(1 - A) + U_sw` と一致すること。
  - `prototype/infracle_proto.py` が、全状態の列挙で遷移の頻度を独立に求めます。`scripts/gen-oracle.sh` の出力として `crates/infracle-cli/tests/oracle/` に入り、`verify` の出力と 1 行ずつ照合します。サンプルは `samples/checkout/checkout-outage.infra` です。
  - `crates/infracle-core/tests/outage.rs` が、ランダムなモデル 300 個で、`F`、`F_sw`、`U_sw` が総当たりの遷移頻度に有理数として一致すること、頻度と平均の積が不稼働率に一致することを確かめます。
  - `prototype/outage_proto.py` が、切り替えの頻度の閉じた式を、遷移の数え上げと、連鎖の時間を進めるシミュレーションに照らします (FO)。
  - 同じファイルが、[outage.md](./outage.md) の試作の数値 (構造による停止 6.8262 回、平均 32.6 分、`A` が 99.95761%) を再現します。
  - 判定の 3 つの値は、`checkout-outage.infra` の `// expect` と `crates/infracle-cli/tests/outage.rs` が示します。

#### P8 で解釈した点

- **確率の基底。** 頻度の `I(e)` と `A` は、台のすべての事象で `mtbf / (mtbf + mttr)` から求めます。`estimate` を持つ事象でも使いません。`avail` の `availability (exact)` と値が違うときは、`avail. (mtbf/mttr)` の行に別に出します。`avail` が `not decided` のときも出します。
- **切り替えの項。** `F_sw` は、サービスが稼働していて、事象 1 つの故障でフェイルオーバーのプライマリが止まり、サービスは止まらない遷移の頻度です。事象 `e` ごとに `w_e × Pr[その遷移が起きる状態]` を足します。構造の項と同じ遷移の数え方で、サービスが止まる遷移は構造の項だけが数えます。式は [formal.md](./formal.md#稼働率と-slo-の判定) にあります。FO の前は、単独でプライマリを止める事象の `1 / mtbf` の和で、`e` が故障中の時間も数え、サービスを止める遷移を構造の項と二重に数えていました。
- **`U_sw` の確率。** 頻度の `U_sw` は `mtbf / (mtbf + mttr)` の確率で求めます。`avail` の `switchover term` は稼働率と同じ基底の確率で求めるので、`estimate` を持つ事象があれば値が違います。その事象の `w_e` は、`avail` の側で `estimate / mtbf`、頻度の側で `1 / (mtbf + mttr)` です。
- **切り替えの数え方の細部。** `switchover` の値が 0 でも、`F_sw` は 0 になりません。1 つの遷移が複数のロールのプライマリを止めれば、`avail` の項と同じく、ロールごとに数えます。
- **単位と丸め。** 1 年は 8760 時間です。回数は小数点以下 2 桁、平均の長さは分で小数点以下 1 桁に、有理数のまま四捨五入します。[outage.md](./outage.md) の出力例は切り替えの平均を `1 min` と書きますが、出力は `1.0 min` です。
- **回数が 0 のとき。** 構造と切り替えの回数が両方 0 なら、平均を出しません。片方が 0 なら、その内訳に平均を付けません。
- **`not decided` と終了コード。** `maxOutages` を持つサービスは、判定を `slo` と同じに扱います。unmet が 1、`not decided` が 2 です。`maxOutages` を持たないサービスの `outages` 行が `not decided` でも、終了コードは変わりません。これがないと、`mtbf` を持たない既存のサンプルがすべて 2 になります。
- **`--basis sla`。** `outages` 行と `outage objective` 行が、どちらも `not decided (NoRatesUnderSla)` です。
- **`maxOutages` の値。** 0 より大きい数値で、小数も書けます。文字列と 0 は `InvalidClause` です。負の数は字句の誤りで `Syntax` です。
- **`// expect`。** 項目 `outages <Service> met|unmet|notdecided` が `outage objective` 行を読みます。
- **未検証の項目。** 平均の停止時間が `mttr` を 0 に近づけると 0 に近づく性質は、`mttr` が 0 の単体テストだけで確かめています。極限は調べていません。

### P9 RTO

実装は `crates/infracle-core/src/recovery.rs` です。設計は [rto.md](./rto.md)、出力の形は [cli-reference.md](./cli-reference.md#meetsrto) にあります。解釈した点は節の終わりの「P9 で解釈した点」に書きます。

- シナリオごとに、サービスが戻るまでの時間を計算し、`Service` の `rto` と比べます。アサーションは `meetsRto(Service, Scenario)` です。ロールの切り替え時間は `switchover` に改めました。入力と目標を同じ名前にしないのは、`sla` と `slo` を分けたのと同じ理由です。
- 修理時間の入力は、平均の `mttr` とは別の項目 `maxRepair` です。`mttr` は平均で、上限ではありません。平均から出した復旧時間で met と出すと、保証と読まれるので、判定には使いません。
- `maxRepair` は、自分で修理を約束できる事象 (アプリの VM など) にだけ書きます。クラウドのゾーンとマネージドサービスには書きません。ベンダーの上限を作らないためです。
- 記憶が壊れる事象 (`destroys`) で、`replication` を持つロールのデータを持つメンバーがすべて失われると、修理だけでは戻りません。失われていないバックアップが稼働してから、新しい項目 `maxRestore` の時間で戻します。バックアップに `maxRestore` がなければ、`maxRepair` のない事象と同じ上限のない事象で、バックアップがなければ戻りません。メンバーが 1 つでもデータを保てば、この規則は働かず、従来どおりです。
- `maxRepair` のない事象は、戻らないとみなした `T_bound` と、すぐ戻るとみなした `T_free` で挟みます。`T_bound` が目標以内なら met、`T_free` が目標を超えるなら unmet、それ以外は `not decided` (`RepairUnbounded`) です。
- 構造は、性質の検査と同じく `estimate` 基底のものを読みます。
- 検証: 時刻を進めて各時刻の状態を直接評価する模擬が、閉形式の復旧時刻と一致すること。
  - Python の試作 `prototype/rto_proto.py` が、サンプルの全事象の 1 個と 2 個の組と各シナリオで、`T_bound` と `T_free` の両方を模擬と比べ、単調性も確かめます。模擬は、状態が変わりうる時刻 (`maxRepair` と切り替えの和) だけを順に見ます。出力は `scripts/gen-oracle.sh` が `crates/infracle-cli/tests/oracle/rto/` に書き、`crates/infracle-cli/tests/oracle.rs` が Rust の値と判定に照合します。
  - Rust は `crates/infracle-core/tests/cross_check.rs` で、ランダムなモデル 300 個、それぞれ 12 個の故障の組、`T_bound` と `T_free` の両方を、実装とは別に書いた模擬と比べます。フェイルオーバーのロール、k-of-n のロール、`in` の連鎖、soft 依存、`maxRepair` のない事象を含みます。
  - 3 つの判定は `samples/checkout/` の 2 つのサンプルと `crates/infracle-cli/tests/rto.rs` が示します。

#### P9 で解釈した点

- **ロールの名前の整理。** `rto` を `switchover` に改めました。古い名前の別名は置かないので、ロールに `rto` を書くと `UnknownClause` です。診断は `SwitchoverMissing` になりました。`avail` の出力の見出しも、`switchover term` と `avail. with switchover` に変えました。見出しの列幅 (24 文字) に収めるためです。重要度の表の列は `switchover share` です。数値、判定、状態数、反例は変わっていません。
- **時間の書き方。** 出力の時間は、1 より大きい個数になる最大の単位で書きます。`60s`、`15m`、`4h`、`24h` です。`1m` ではなく `60s` と書くので、[rto.md](./rto.md) の出力例と同じです。
- **met の時刻。** `maxRepair` のない故障事象が早められるときは、`recovers within T` です。`T` は、その事象が戻らないとした最悪の時刻です。すべて `maxRepair` があるか、結果に効かないときは `recovers at T` です。
- **unmet の時刻。** `maxRepair` のない故障事象が遅らせうるときは、`recovers no earlier than T` です。`T` は、その事象がすぐ戻るとした最良の時刻です。
- **連鎖。** 同じ時刻を決めた経路が複数あるときは、短い経路、それも同じなら宣言の早いものを示します。時刻が 0 のときは連鎖がなく、`recovers at 0s` だけです。
- **待つ事象。** `RepairUnbounded` が出す事象は、`maxRepair` がない故障事象のうち、ほかの事象の戻る側と戻らない側の分け方をうまく選ぶと、その事象だけで判定が変わるものです。サービスの台に入らない事象や、すでにスタンバイが代わる事象は出しません。`maxRepair` のない故障事象が 13 個以上のときは、判定せずにすべて出します。
- **平均の復旧時刻。** `not decided` に添える値は、`mttr` を修理時間とし、`mttr` のない故障事象を戻らないとした復旧時刻です。有限なら出し、戻らなければ出しません。
- **`--basis`。** `meetsRto` は `--basis sla` でも同じ出力です。`VacuousUnderSla` は起きません。
- **復元の時刻 (P10 の後に足した規則)。** バックアップ `B` からの復元は `T(B) + maxRestore(B)` です。`B` が止まっていれば、修理を待ってから戻します。複数のバックアップは最小を取ります。メンバーの `T` は、修理の `T` と復元の時刻の大きい方です。
- **データが残るメンバー。** データを持つメンバーが 1 つでも失われていなければ、失われたメンバーは数えません。複製の作り直しは、サービスの復旧に入れません。`replication: "none"` では、データを持つのはプライマリだけなので、プライマリが失われると、スタンバイも復元を待ちます。
- **上限のない復元。** `maxRestore` のないバックアップは、`maxRepair` のない事象と同じに数えます。同じコンポーネントが故障し、`maxRepair` もない場合は 1 つの事象で、修理と復元の両方を同時に戻らない、またはすぐ戻るとします。`RepairUnbounded` はそのコンポーネント名を出します。
- **復元の循環。** バックアップが、復元するロールに hard 依存していると、復元は自分を待つので戻らない (`never`) とします。
- **範囲外。** `maxRestore` は、バックアップでないコンポーネントに書いても読まれず、検査もしません。

### P10 RPO

実装は `crates/infracle-core/src/loss.rs` です。設計は [rpo.md](./rpo.md)、出力の形は [cli-reference.md](./cli-reference.md#meetsrpo) にあります。解釈した点は節の終わりの「P10 で解釈した点」に書きます。

- データを持つロールに、複製の方式 `replication` (`sync`、`async`、`none`) と、`async` の遅れの上限 `maxLag` を書けます。バックアップを保存するコンポーネントには、`backupInterval` と項目 `backsUp: [<Role>]` を書きます。
- 記憶が壊れる事象は、シナリオの新しい項目 `destroys: [<Domain か Component>]` で書きます。`fails` を含むので、`survives`、`meetsRto`、`VacuousScenario`、`impact` の意味は変わりません。
- シナリオごとに失うデータの時間幅を計算し、`Service` の `rpo` と比べます。アサーションは `meetsRpo(Service, Scenario)` です。損失の表は、型付きの列挙 `Rule` の 5 行で、[rpo.md](./rpo.md#損失の計算) の表と同じ順です。
- 損失は、宣言された上限だけから決まるので、データを持つロールがあれば `not decided` は起きません。サービスが hard 依存でたどれる `replication` 付きのロールがなければ、検査したデータがないので `not decided` (`NoDataRole`) です。
- 検証: [rpo.md](./rpo.md#例で確かめる値) の 6 行を、手で求めた値と照合します。
  - `samples/rpo/` の 3 つのサンプルが 6 行を再現し、先頭行の `// expect` ヘッダが判定を照合します。`crates/infracle-cli/tests/rpo.rs` が、各行の出力の 1 行を丸ごと照合します。
  - `crates/infracle-core/tests/rpo.rs` が、ランダムなモデル 300 個、それぞれ 20 組の障害で、損失の単調性と、同期が非同期より多く失わないことを確かめます。
  - Python の試作は作りません。損失は閉形式で、表の 6 行と上のランダムな性質が、独立した照合を兼ねるためです。

#### P10 で解釈した点

- **`destroys` は `fails` を含む。** 実装は、`destroys` の事象を `fails` にも入れます。すでに `fails` にある事象を `destroys` に書いても、故障の集合は変わりません。
- **失われたデータ。** コンポーネントのデータは、そのコンポーネント、またはそれが置かれたドメインが `destroys` に書かれていれば、あるいはそのドメインが `in` をたどった先のドメインに含まれれば、失われます。
- **止まっているか。** プライマリが止まっているかは、`estimate` 基底の構造 (配置、`in`、メンバー、hard 依存) で、`recover_node` が時刻 0 に戻っていないかを見て決めます。
- **プライマリ。** `mode: "failover"` のロールは `primary` を付けたメンバーです。メンバーが 1 つのロールは、そのメンバーです。
- **`none` のロール。** メンバーのデータを持つのはプライマリだけです。スタンバイは数えません。プライマリが失われればバックアップに頼ります。
- **ロールの選び方。** サービスの損失は、到達できるロールの損失の最大です。同じなら宣言の早いロールの理由を出します。
- **`maxLag` と `backupInterval` の範囲。** どちらも 0 を書けます。`async` でないロールの `maxLag` と、`replication` のないロールへの `backsUp` は、読まれない設定を検査済みに見せないため、`InvalidClause` です。
- **`backsUp` のコンポーネント。** ロールのメンバーではないので、`OrphanComponent` から外します。
- **`async` の単調性の例外。** 損失は、失われる事象を増やすと必ず増えるわけではありません。`async` のロールで、昇格先のスタンバイが失われると、昇格が起きずプライマリが修理を待つので、損失は `maxLag` から 0 に下がります。[rpo.md](./rpo.md#損失の計算) の表の 2 行目と 3 行目の帰結で、表のとおりです。サービスが長く止まる代わりに、書き込みは失いません。`sync` と `none` では起きません。
- **`--basis`。** `meetsRpo` は `--basis sla` でも同じ出力です。

### P11 論理的な破損と保持期間

実装は `crates/infracle-core/src/loss.rs` の `usable_backups` と、`recovery.rs` の `Restore` です。設計は [corruption.md](./corruption.md)、出力の形は [cli-reference.md](./cli-reference.md#meetsrpo) にあります。解釈した点は節の終わりの「P11 で解釈した点」に書きます。

- 項目 `corrupts` と `maxDetection` (シナリオ)、`retention` (コンポーネント) を足します。時刻 0 は破損に気づいた時刻です。
- 破損したロールのバックアップは、`destroys` で失われておらず、`retention >= backupInterval + maxDetection` のときに使えます。損失と復旧時刻は、同じ関数 `usable_backups` でこれを判定します。
- 損失は、使えるバックアップの `backupInterval` の最小に `maxDetection` を足したものです。使えるバックアップがなければ上限なしです。スタンバイと複製の方式は数えません。
- 復旧時刻は、破損したロールのメンバーが `max(T, 復元の時刻)` を待つ規則です。`destroys` でデータを失ったロールと同じで、使えるバックアップだけが候補です。
- `survives` と `VacuousScenario` は、破損したロールのすべてのメンバーを時刻 0 に止まった事象として数えます。
- 検証: [corruption.md](./corruption.md#例で確かめる値) の 8 行を、手で求めた値と照合します。
  - `samples/rpo/checkout-corruption*.infra` の 6 つのサンプルが 8 行を再現し、`// expect` ヘッダが判定を照合します。`crates/infracle-cli/tests/corruption.rs` が、各行の `meetsRpo`、`meetsRto`、`survives` の出力を 1 行ずつ丸ごと照合します。
  - `prototype/rto_proto.py` が、使えるバックアップを、破損の時刻と取った時刻の列挙で求め、復旧時刻を `crates/infracle-cli/tests/oracle/rto/` に書きます。`crates/infracle-cli/tests/oracle.rs` が Rust の値と判定に照合します。
  - `crates/infracle-core/tests/cross_check.rs` が、ランダムなモデルで、列挙で使えるバックアップを決める模擬と復旧時刻を比べます。
  - `crates/infracle-core/tests/corruption.rs` が、保持期間、気づくまでの時間、複製の方式についての性質を、ランダムなモデルで確かめます。
  - 結果は [corruption.md](./corruption.md#実装の結果) に記録します。

#### P11 で解釈した点

- **時間の書き方。** 出力の時間は P9 と同じ形です。設計の表の `6h5m` は、出力では `365m` です。1 より大きい個数になる最大の単位で書くからです。
- **使えるバックアップの判定。** 保持期間と間隔の両方がなければ使えません。`retention` がなければ `RetentionMissing`、`backupInterval` がなければ `BackupIntervalMissing` で、どちらもエラーなので、検査の中でこの場合は起きません。
- **損失を決めるバックアップ。** 使えるバックアップのうち `backupInterval` が最小のものです。同じなら宣言の早いものです。損失は `backupInterval + maxDetection` で、`maxDetection` はバックアップによらず同じなので、最小の間隔が最小の損失になります。
- **`NoUsableBackup` の出力。** 上限のない損失の行は、従来の `Lost` の行が目標を添えないのに対し、破損の行は設計の例どおり `objective` を添えます。
- **診断の位置。** `DetectionMissing` と、`corrupts` のないシナリオの `maxDetection` の `InvalidClause` は、シナリオの宣言の位置です。項目の位置を持たないからです。`RetentionMissing` はコンポーネントの宣言の位置で、コンポーネントごとに 1 つです。複数のシナリオが同じロールを `corrupts` しても、最初のシナリオの名前を出します。`corrupts` が `replication` のないロールに付く `InvalidClause` は、述語の位置です。
- **`corrupts` と `fails` の併用。** 破損のシナリオに `fails` の事象があれば、それは従来どおり止まり、修理を待ちます。メンバー自身の修理と復元の大きい方がメンバーの `T` です。使えるバックアップ自身が止まっていれば、その修理を待ってから復元します。
- **`corrupts` と `destroys` の併用。** 破損したロールのメンバーがすべて `destroys` で失われていても、損失は破損の規則で決まります。破損の規則は表より先で、`destroys` が影響するのは使えるバックアップの判定だけです。
- **`survives` の止まるメンバー。** 破損したロールのメンバーは、`replication: "none"` のスタンバイも含めて、すべて止まります。スタンバイは代わりに出せるデータを持たず、`meetsRto` もすべてのメンバーを復元まで待たせるからです。こうすると 2 つの検査は食い違いません。`destroys` で `replication: "none"` のプライマリを失った場合は、スタンバイが止まらないまま `meetsRto` が復元を待つ食い違いが残っています (P9 の「データが残るメンバー」)。
- **`--basis sla`。** `Database` のようにロールが `sla` を持つと、`survives` は `not decided (VacuousUnderSla: Db1 absorbed by Database; Db2 absorbed by Database)` です。止まるメンバーを契約が覆うからで、既存の `fails` と同じです。`meetsRpo` と `meetsRto` は `--basis` に関係しません。
- **サービスが届かないロール。** サービスが hard 依存でたどれないロールの破損は、そのサービスの損失にも復旧時刻にも効きません。従来の `destroys` と同じです。

## 進め方

段階は P7、P9、P10、P8、P11 の順に実装し、すべて終えました。P4 (容量の縮退) は、必要になったときに実装するという以前の決定のまま、実装していません。

- P7 は新しい入力が要らず、既存のモデルですぐに使えたので最初にしました。
- RTO と RPO は、設計レビューで稼働率の次に問われる指標なので、P8 より先にしました。
- P8 は `mtbf` と `mttr` を持つモデルでしか値が出ないので、最後にしました。

各段階は、設計書を先に書き、プロトタイプか小さな例で数値を確かめてから実装しました。指標をまとめて試すサンプルは `samples/metrics/` にあります。
