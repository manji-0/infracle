# infracle CLI リファレンス

<!-- constrained-by ./design.md#検査 -->
<!-- constrained-by ./design.md#出力の約束 -->

この文書は `infracle` コマンドのサブコマンド、フラグ、終了コード、出力の形を定めます。言語の構文は [language-reference.md](./language-reference.md) にあります。

## サブコマンド

```text
infracle check  <path>
infracle avail  <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N]
infracle cuts   <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N]
infracle verify <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N]
```

`<path>` は `.infra` ファイル、またはディレクトリです。ディレクトリは、その下の `.infra` ファイルをパスの順にすべて読み、1 つのモデルとして扱います。

| サブコマンド | 出すもの |
|---|---|
| `check` | 静的検査の診断だけ。数値は計算しない |
| `avail` | サービスごとの基本事象、厳密な稼働率、フェイルオーバー項、RTO 込みの稼働率、soft 依存まで稼働する確率、SLO 判定 |
| `cuts` | サービスごとの最小カットセット |
| `verify` | `avail` と `cuts` の全部と、すべての `survives` と `tolerates` の判定 |

## フラグ

| フラグ | 既定 | 意味 |
|---|---|---|
| `--basis estimate` または `sla` | `estimate` | 計算の基底。`estimate` は `estimate` と `mtbf`/`mttr` を、`sla` は `sla` だけを使う |
| `--max-cut N` | 3 | 列挙する最小カットセットの最大の大きさ。`tolerates` の探索には効かない |
| `--bdd-nodes N` | 500000 | BDD の節点数の上限。超える計算は `not decided` になる |

## 終了コード

| コード | 意味 |
|---|---|
| 0 | すべての判定が met で、数値の欠けも上限超えもない |
| 1 | unmet の判定が 1 つ以上ある、またはエラー (診断のエラー、読み込めないファイル、フラグや引数の誤り) がある |
| 2 | not decided が 1 つ以上あり、unmet はない |

unmet は not decided より優先します。`not decided` を `met` とみなすことはありません。数値を出せない稼働率、フェイルオーバー項、カットセットも not decided に数えます。

## 出力の形

出力は標準出力に出ます。先頭は必ず `bounds:` 行です。

```text
bounds: exact availability by ROBDD (node cap 500000); cut sets up to size 3; basis estimate; failover term first order
```

`check` の `bounds:` 行は `bounds: static checks only; no numeric bound applies` です。

`bounds:` 行の次に診断が出ます。エラーを先に、ソース順に並べます。形は `path:line:col: severity[Code]: message` です。エラーがあると、そこで終わります。`check` は、エラーがなければ最後に `ok` を出します。

診断の後に、サービスごとの節が続きます。

```text
service Checkout "注文確定"
  basic events:            11: App1, App2, Az1, Az2, Db1, Db2, Dns, Lb, NatA, PayGw, Tokyo
  availability (exact):    99.88363%
  failover rto term:       0.00083%
  availability with rto:   99.88280%
  full (soft deps up):     99.78375%
  slo 99.9% / 30d: unmet  (expected downtime 50.6 min, budget 43.2 min)
  minimal cut sets (size <= 3): 10
    {Az1}
    {Dns}
    {App1, App2}
```

- `basic events` は、サービスが構造として依存する基本事象の数と、名前順の一覧です。
- `availability (exact)` は、ROBDD で求めた厳密な稼働率です。百分率を小数点以下 5 桁で示します。丸めは有理数のまま行います。
- `failover rto term` は、`mode failover` のロールごとに、プライマリだけを止めてサービスは止めない基本事象の故障率に `rto` を掛けた和です。一次近似で、故障の重なりを無視します。
- `availability with rto` は、`1 - ((1 - 稼働率) + フェイルオーバー項)` です。
- `full (soft deps up)` は、soft 依存まで稼働する確率です。縮退していない確率にあたります。
- `slo` 行は、不稼働率 `(1 - 稼働率) + フェイルオーバー項` を `1 - slo` と有理数で比べた判定です。想定停止時間とエラーバジェットを、期間に対する分で示します。`slo` を持たないサービスにこの行はありません。
- `minimal cut sets` は、大きさの昇順、同じ大きさでは名前順に並べます。大きさ 1 のカットセットが単一障害点です。

`verify` は節の後に空行を置き、アサーションを宣言の順に出します。

```text
survives(Checkout, LoseAz1): unmet  [down]
  asserted at samples/checkout/checkout.infra:69:1
survives(Checkout, LoseCache): met  [degraded]
tolerates(Checkout, 1).over(zone): unmet  counterexample {Az1}
  Az1 declared at samples/checkout/checkout.infra:7:8
```

- `survives` は判定の後に `[up]`、`[degraded]`、`[down]` を付けます。unmet のときは、アサーションの位置を `asserted at` で示します。
- `tolerates` が unmet のときは、最小のカットセットを反例に出し、その基本事象の宣言位置を 1 つずつ示します。

## not decided

判定を決められないとき、判定語は `not decided (理由)` になります。理由は 3 つです。

| 理由 | 意味 |
|---|---|
| `no figure for A, B` | 基底が要る数値を持たない基本事象が、サービスの台にある。1.0 とみなさない |
| `FailoverRateMissing: R: E has no mtbf` | ロール R のプライマリを止める基本事象 E が `mtbf` を持たず、故障率を出せない。部分和で判定しない |
| `BDD node cap N exceeded` | BDD の節点数が上限を超えた |

稼働率が `not decided` でも、構造だけで決まるカットセットとアサーションは出ます。

## 例

```text
$ infracle verify samples/checkout/checkout-fixed.infra
$ infracle avail samples/checkout/checkout-fixed.infra --basis sla
$ infracle cuts samples/checkout/checkout.infra --max-cut 2
$ infracle check models/
```

2 つ目は、契約の下限だけを根拠にした稼働率です。SLO を満たさないので、終了コードは 1 です。
