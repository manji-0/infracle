# 文法の整理: 関係を宣言の節にする

<!-- constrained-by ./design.md#言語 -->
<!-- constrained-by ./language-reference.md#型と宣言 -->

この文書は、関係の書き方を述語から宣言の節へ移し、時間を引用符なしで書く変更を定めます。

## 理由

サンプル全体の 788 行のうち 382 行 (48%) が、`placed`、`fulfils`、`requires`、`within`、`fails`、`destroys`、`corrupts`、`backs_up` の関係述語でした。ほとんどは宣言と 1 対 1 に対応しています。読む人は、1 つの部品について宣言と 2〜3 本の述語を探して合わせる必要があります。

関係を宣言の節にすると、部品の性質と置き場所と役割が 1 か所にまとまり、行数はほぼ半分になります。

これまでは、構文を rdra-ish と同じ形 (宣言と関係述語) にする方針でした。infracle のモデルでは関係のほとんどが宣言に従属するので、この方針から外れます。rdra-ish から引き続き借りるのは、宣言の形、診断の書式、`module` と `import` です。

## 変更

### 関係の節

| 節 | 付く kind | 値 | 置き換える述語 |
|---|---|---|---|
| `in` | `domain` | ドメインの並び | `within(D, Parent)` |
| `in` | `component` | ドメインの並び | `placed(C, D)` |
| `fulfils` | `component` | ロールの並び。項目に `primary` を付けられる | `fulfils(C, R)`、`fulfils(C, R).primary()` |
| `requires` | `component`、`role`、`service` | ロールの並び。項目に `soft` を付けられる | `requires(X, R)`、`requires(X, R).soft()` |
| `backs_up` | `component` | ロールの並び | `backs_up(C, R)` |
| `fails` | `scenario` | ドメインかコンポーネントの並び | `fails(Sc, X)` |
| `destroys` | `scenario` | ドメインかコンポーネントの並び | `destroys(Sc, X)` |
| `corrupts` | `scenario` | ロールの並び | `corrupts(Sc, R)` |

- 並びは `,` で区切ります。`requires Resolve, Ingress, AppTier` のように書きます。
- 並びの項目の後ろに、元のチェーンメソッドと同じ語を付けられます。`fulfils Database primary` は `.primary()`、`requires Session soft` は `.soft()` にあたります。付けられる語は、`fulfils` では `primary`、`requires` では `soft` だけです。ほかの語は、次の節の名前として読みます。
- `,` の並びを書けるのは関係の節だけです。値の節 (`sla 99.9, 99.5` など) に `,` を書くと `Syntax` です。
- 同じ節を 2 回書くと、これまでどおり `InvalidClause` です。並びにまとめます。
- 並びの名前は、ほかの宣言と同じく、前方参照も別ファイルへの参照もできます。名前がなければ `UnknownReference`、kind が違えば `WrongKind` で、どちらも並びのその名前の位置で報告します。
- 同じ並びに同じ名前を 2 回書くと `InvalidClause` です。`primary` と `PrimaryMissing`、`PrimaryAmbiguous` の規則は、これまでと同じです。
- 関係の節はプロファイルに書けません (`UnknownClause`)。プロファイルは値の定義で、構成ではないからです。

### 述語として残すもの

アサーションと性質は関係ではないので、述語の形のまま残します。

- `survives(S, Sc)`、`tolerates(S, n)`、`tolerates(S, n).over(level)`、`meets_rto(S, Sc)`、`meets_rpo(S, Sc)`
- `property` の形 (`single_active`、`always`、`recovers`) とそのチェーンメソッド

チェーンメソッド `.primary()` と `.soft()` は、並びの項目に付ける語になります。消えた述語の名前を書くと `UnknownPredicate` になり、メッセージで置き換え先の節を示します。

### 時間

時間は `45m`、`1.5h`、`60s`、`30d` のように、数値の直後に単位を続けて書きます。

- 字句解析器は、数値の直後に空白なしで `s`、`m`、`h`、`d` が続き、その後に識別子の文字が続かないものを、時間の字句として読みます。
- 引用符付きの時間 (`"45m"`) は `InvalidClause` で、引用符を外すよう促します。
- `as_of` の日付は文字列のままです。

## 例

```text
domain Tokyo "ap-northeast-1"   level region  mtbf 43800h mttr 2h
domain Az1   "ap-northeast-1a"  level zone    mtbf 8760h  mttr 4h  in Tokyo

component App1 "app (1a)"  from aws.Ec2Instance  mtbf 720h mttr 45m max_repair 2h
  in Az1  fulfils AppTier  requires EgressA
component Db1  "RDS primary (1a)"  type rdbms  mtbf 2000h mttr 1h  in Az1  fulfils Database primary
component Db2  "RDS standby (1c)"  type rdbms  mtbf 2000h mttr 1h  in Az2  fulfils Database

role AppTier  "注文 API"  requires Database, Session soft
role Database "注文 DB"   mode failover  switchover 60s  replication sync

service Checkout "注文確定"  slo 99.9  rto 15m  rpo 5m
  requires Resolve, Ingress, AppTier, Database, Payment

scenario LoseAz1 "1a 全断"  fails Az1

survives(Checkout, LoseAz1)
meets_rto(Checkout, LoseAz1)
```

## 移行

言語はまだ公開していないので、古い形を残す期間は設けません。

- 変換は手作業でなく、スクリプト `scripts/migrate-grammar.py` で行います。関係述語を対応する宣言の節へ移し、時間の引用符を外します。サンプル、組み込みプリセット、Rust のテストに埋め込んだモデル、プロトタイプの入力に同じスクリプトを使います。
- 変換は、述語の順序を宣言ごとの並びの順序として保ちます。ロールのメンバーの順序は、変換後はコンポーネントの宣言の順序になります。これが元の `fulfils` の順序と違う場合と、関係の主語の宣言が別のファイルにある場合、変換スクリプトは失敗します。順序は、時相の反例や復旧時刻の同点の選び方に影響しうるからです。
- 2 段で進めます。先に時間の字句、次に関係です。段ごとに出力の一致を確かめてコミットします。
- 文書のコード例と本文、診断メッセージの古い述語名も直します。
- Python のプロトタイプ (`infracle_proto.py`、`temporal_proto.py`、`rto_proto.py`) のパーサーも新しい形に直します。照合用の出力はプロトタイプから作るからです。

## 検証

- 変換の前後で、すべてのサンプルの `check`、`avail`、`cuts`、`impact`、`verify` の出力が、両方の基底で一致すること。違ってよいのは、診断とアサーションに付く行と列の番号だけです。
- 照合用の出力ファイルが、プロトタイプを直したあとで作り直しても変わらないこと。
- 新しい診断 (並びの中の未定義の名前、kind の違い、並びの中の重複、値の節の `,`、引用符付きの時間、消えた述語の名前) が、それぞれ 1 つの診断になること。
- ランダムなモデルの生成器 (`cross_check.rs`、`outage.rs`、`rpo.rs`) を新しい形で生成するように直し、網羅の下限とテストの件数が前後で変わらないこと。
- リポジトリ全体に、消えた述語名に `(` が続く箇所と引用符付きの時間が残っていないこと。残ってよいのは、廃止を確かめるテストとこの文書だけです。
- 行数の削減を、変換前後のサンプルの行数で示すこと。
