# Who may call a function (P54)

<!-- derived-from ./permission-questions.md#limits-of-the-join -->
<!-- constrained-by ./compromise.md#channel-rules -->
<!-- constrained-by ./compromise.md#additions-to-s3a -->
<!-- constrained-by ./permission-questions.md#departures-from-decisions-9-and-10 -->
<!-- constrained-by ./data-policies.md#decision-8-a-functions-resource-policy -->

Status: **the user took every recommended Decision (2026-12-29). P54a is [implemented](#implemented-p54a), with departures to confirm.** "Today" is the binary of `8a553fa`. [`prototype/callers/probe.py`](../prototype/callers/probe.py) reproduces every answer that this memo quotes.

A function in a VPC with a function URL that is open to everybody counts as out of reach. `resistsCompromise` and `cannot(...).withFootholds(n)` are `met` where an attacker needs no takeover at all. The import does not read the URL, and the way to write it by hand that the documentation advised gives the same wrong `met`.

## Overview

| # | Question | Recommended | Changes an earlier rule |
|---|---|---|---|
| [1](#decision-1-what-a-call-is) | What a call is in the model | A message: the way in is a channel | Corrects the advice of P52e |
| [2](#decision-2-between-calls-and-connections) | A gateway that leads into a VPC, a load balancer that calls a function | A channel may deliver to a relay, and a relay may forward to a channel | **S3: only ways are added** |
| [3](#decision-3-a-caller-that-the-state-shows-in-part) | A trigger of which the state shows a trace, but not who can fire it | `sendersUnread: true`, which makes a `met` that rests on it `not decided` | no |
| [4](#decision-4-a-caller-that-no-state-shows) | A URL or a permission that may lie in another state | `not decided` where a `met` rests on there being none, until `noUnseenCallers: true` | **S3b: some `met` become `not decided`** |
| [5](#decision-5-who-may-call-by-a-permission) | Who may call by a permission | As senders of a queue are read, with `write` on the channel | **P45: `lambda:InvokeFunction` gives nothing** |
| [6](#decision-6-api-gateway) | API Gateway | A channel for each kind of authorization | no |
| [7](#decision-7-google-cloud) | Cloud Run and Cloud Run functions | The same, as the last stage | no |
| [8](#decision-8-what-stays-out) | Availability | Not in this stage | no |

## Findings

<!-- derived-from #overview -->

**The advice was wrong.** [permission-questions.md](./permission-questions.md#limits-of-the-join) said to write the gateway with `forwardsTo`, or the function with `attaches: [Internet]`. Both connect to the function, so its security group stops them. A call does not pass that security group.

| Function in a VPC, security group admits nobody, database behind it | `resistsCompromise(Fn, 0)` | `resistsCompromise(Db, 1)` |
|---|---|---|
| Gateway as a relay (`forwardsTo`) | `met`, wrong | `met`, wrong |
| `attaches: [Internet]` on the function | `met`, wrong | `met`, wrong |
| Gateway as a channel (`sendersAll: true`, `deliversTo`) | `unmet` | `unmet` |

**The import misses every such way.** `qsecure` with one more resource:

| Added to the state | Today | Right |
|---|---|---|
| An open function URL on `notifier` (no VPC) and `worker` (VPC) | Both `met` | Both `unmet` |
| An HTTP API with open routes to both | Both `met` | Both `unmet` |
| A load balancer whose target is `worker` | `check` rejected the generated model (`RoleUnderfilled`) until 2026-12-29; now `met` | `unmet` |

**A way in that nobody can use hides a doubt.** An imported function on no network is `not decided`. Add a channel with `senders: []` that delivers to it, and it is `met`. So an import that merely wrote each URL as a channel would turn `not decided` into `met` for a URL that only IAM opens. Any stage below has to keep this rule: **one more resource that lets somebody call never moves a verdict toward `met`.**

## What the providers document

Pages read on 2026-12-29 through a fetching agent. No script checks these quotes yet: P54b adds them to `sources.py`.

| Fact | Source |
|---|---|
| `NONE` still needs a policy: it "must grant public access before your function URL can receive requests". The console and SAM write it, the API does not | [Function URL access](https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html) |
| "Starting in October 2025, new function URLs will require both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` permissions" | The same |
| In one account an identity policy or the function's policy is enough. Across accounts it takes both | The same |
| A URL is on an alias or on `$LATEST`, and is reached "through the public Internet only" | [Function URLs](https://docs.aws.amazon.com/lambda/latest/dg/urls-configuration.html) |
| "If you grant permission to a service principal without specifying the source, other accounts could potentially configure resources in their account to invoke your Lambda function" | [AddPermission](https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html) |
| "Valid values are `NONE` for open access, `AWS_IAM` …, `CUSTOM` …, `COGNITO_USER_POOLS` …, or `JWT`" | [PutMethod](https://docs.aws.amazon.com/apigateway/latest/api/API_PutMethod.html) |
| "Don't use API keys for authentication or authorization to control access to your APIs" | [Usage plans](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html) |
| A Lambda authorizer of a WebSocket API: "You can only use a Lambda authorizer function for the `$connect` route" | [WebSocket authorizers](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-lambda-auth.html) |
| A private API is "only callable from within an Amazon VPC" | [Private APIs](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-apis.html) |
| A VPC link V2 has network interfaces, subnets and security groups in the account | [VPC links](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vpc-links.html) |
| Cloud Run is public by `allUsers` with `roles/run.invoker`, or with the invoker check off (`invoker_iam_disabled`). Ingress `internal` blocks the internet "before IAM is evaluated, even if the service is configured as public" | [Public access](https://docs.cloud.google.com/run/docs/authenticating/public), [Ingress](https://docs.cloud.google.com/run/docs/securing/ingress) |

**Inferred, not quoted:** no page that I read says outright that a function's own security groups do not filter calls. The pages say that a function "runs inside a VPC that is owned and managed by the Lambda service", that attaching it "has no effect on" that VPC, and that "all outbound requests go through the VPC" ([networking](https://docs.aws.amazon.com/lambda/latest/dg/foundation-networking.html), [troubleshooting](https://docs.aws.amazon.com/lambda/latest/dg/troubleshooting-networking.html)). If the inference were wrong, this memo would report too many ways in, and none too few. Two more readings are inferred and marked so below: that a URL from before October 2025 works with one permission, and that the other routes of a WebSocket API are as open as `$connect`.

## Decision 1: what a call is

<!-- constrained-by #findings -->

| Option | Effect | Cost |
|---|---|---|
| **(a) A message. The way in is a channel, with `senders` or `sendersAll`, that delivers to the function** | Right in every case of the findings. "Permissions alone decide whether something can be put into a channel" is how a call works: the provider asks for a permission and hands the request over | A gateway is written with words that were made for queues |
| (b) A connection, by a relay | Wrong in a VPC, as shown. To repair it, a firewall would have to be ignored for some relays | A flag on the relay |
| (c) A field of its own on the function, `callers` | Reads well for a function. A second set of rules for what `senders` already says, in both checks, `drift` and the editor | A field and its rules |

**Recommended: (a).** The reason is the meaning, not that it needs no new word. The rule for the receiver fits as well: whoever is called is entered with one takeover, and its firewall is not read.

## Decision 2: between calls and connections

<!-- constrained-by #decision-1-what-a-call-is -->
<!-- constrained-by ./compromise.md#connection-conditions -->

Two real arrangements cross from one kind to the other, and neither can be written today. The probe answers `met` for both, wrongly.

- **An API with a VPC link.** The request is a call, and leaves the link's network interfaces as a connection to an internal load balancer.
- **A load balancer with a function as its target.** The attacker connects to the balancer, which calls the function.

| Option | Effect | Cost |
|---|---|---|
| **(a) Two rules.** A channel that delivers to a relay puts the attacker at that relay, as if he had connected to it. A relay whose `forwardsTo` names a role with a channel in it puts its requests into that channel | Both are right, and each part keeps its own firewall: that of the balancer decides who connects to it, and that of the VPC link is what the target admits | The closure of both checks and their two reference implementations. The Lean proofs keep the moves abstract (`Reach.lean`), so no proof changes |
| (b) Leave both out, with a note and a doubt | No wrong `met`, and `not decided` for each such state | A note |
| (c) Let one component have `forwardsTo` and `deliversTo` | It has one firewall, but the way in and the way out have different ones | A rule is lifted (`InvalidClause`) |

**Recommended: (a).** Each rule only adds a way, so the closure stays monotone. `senders: [Alb]` still gives nothing: a relay has no credentials, and only its `forwardsTo` says what it calls.

**Who fulfils the target group.** The function does. Load balancers `requires` their target groups (P21), so the balancer then goes down with its function. If the channel, which has no figure, were a member, the group would survive the loss of the function. So the channel gets a role of its own, which only `forwardsTo` names. Without a member, `check` rejects the model.

**A warning for models written by the old advice.** They stay `met`, since a hand-written connection to a function in a VPC means what it says. A relay that forwards to a part of `type: "function"` without a channel to it gets a warning that says to write the channel.

A VPC link of a REST API (V1) has no security group in the state. Its channel delivers to the Network Load Balancer itself, past the balancer's firewall, with a note.

## Decision 3: a caller that the state shows in part

<!-- constrained-by #findings -->
<!-- constrained-by ./permission-questions.md#a-trace-in-the-state -->

A permission for `events.amazonaws.com`, a route that wants a token, a private API: somebody may call, and the state does not say who.

| Option | Effect |
|---|---|
| (a) Read as anyone (`sendersAll`) with a note | Each function behind a bucket event or a login is `unmet` without a takeover. Mostly wrong |
| (b) Read as nobody with a note | A wrong `met` |
| **(c) `sendersUnread: true` on the channel. A check is asked with the channel closed and with it open. Where the two differ, it is `not decided` and names the channel** | Neither is claimed |

**Recommended: (c).** `cannot(...).withFootholds(n)` asks twice already, for parts on no network. The user settles it with an `override` of `senders`, `sendersAll` or `sendersUnread: false`.

## Decision 4: a caller that no state shows

<!-- constrained-by #findings -->
<!-- constrained-by #decision-3-a-caller-that-the-state-shows-in-part -->
<!-- constrained-by ./compromise.md#additions-to-s3a -->

A function URL or a permission may lie in another state. Today the answer depends on something that has no bearing on it:

- **On no network, and nothing delivers to it:** `not decided`.
- **On no network, and a queue delivers to it:** `met` in the plain check (S3b), `not decided` in the joined ones (P52e).
- **In a VPC:** `met` in all of them.

| Option | Effect | `met` that change: the 21 checks of the tracked intents | The 20 questions "is this function reached with 0 or 1 takeovers" |
|---|---|---|---|
| (a) Never a doubt, only a note | `not decided` turns into `met` as soon as a channel is written. Against the rule of the findings | 0 | 0 |
| (b) A doubt for functions on no network, as P52e has it | Adding a `vpc_config` turns `not decided` into `met` | 5 | 10 |
| **(c) A doubt for every imported function and service, in a VPC or not** | One rule, for the target and for every function on the way to it | 5 | 11 |

The counts are measured: `probe.py` opens a channel to the functions and counts the `met` that turn into `unmet`. Those are the ones that would become `not decided`. The five are four checks of `qsecure` (`Reporter`, `Auditor`, `Notifier`, `PartnerSync`) and one of `pgsecure` (`PartnerSync`). Each asks about a function itself. No check of a database, a machine or a queue changes.

**Recommended: (c).** `unmet` stays `unmet`, and hand-written functions keep their verdict.

**To settle it: `noUnseenCallers: true` on the function, or on its `Account` for all of them.** It says that the ways in that the model holds are all there are. As with `noUnseenDenials`, it does not settle a caller of which the state holds a trace (Decision 3). It replaces the detour of P52e, a network with nothing leading to it.

## Decision 5: who may call by a permission

<!-- constrained-by #decision-1-what-a-call-is -->
<!-- constrained-by #decision-3-a-caller-that-the-state-shows-in-part -->
<!-- constrained-by ./iam-import.md#the-action-table -->

A machine whose role has `lambda:InvokeFunction` can call the function without any URL. Take it over and the function is one takeover further. No check sees that today.

| In the state | Reading |
|---|---|
| A URL with `NONE` | `sendersAll`. Also where the permission is not in the state, with a note, since the console writes one. Only an `aws_lambda_resource_policy`, which holds the whole policy, can show that nobody may |
| A URL with `AWS_IAM` | Whoever has `lambda:InvokeFunctionUrl`. The second permission of 2025 is not asked for, since an older URL seems to work without it (inferred: the page speaks of new URLs only) |
| `lambda:InvokeFunction` on the function | Its senders, read as those of a queue: roles of the state, other accounts, `"*"` |
| A URL or a permission on an alias or a version | Of the function, toward reachable. `can` may not rest on it |
| A permission for a service, whose `source_arn` is an API, a topic or a target group of the state | That resource is the way in, and is read as such |
| The same without `source_arn` and `source_account` | `sendersAll` with a note: AWS says that other accounts can use it |
| Any other permission for a service | `sendersUnread` |

**`lambda:InvokeFunction` and `lambda:InvokeFunctionUrl` become `write` on the channel**, not on the function. P45 gave them nothing, since to call a function changes neither its code nor its data, and that stays: `cannot(X, "write", Fn)` does not change. With `write` on the channel, `withFootholds` follows a stolen permission to call, and `can(Support, "write", FnCalls)` asks whether somebody may call. The rows go through `sources.py` as every row does.

**What is written.** One channel per function that somebody may call by permission (`<Function>Calls`), and one per URL. A function nobody calls gets none. A state with a role that has `lambda:*` gets new lines, so `import --check` and `drift` report a difference until it is imported again.

## Decision 6: API Gateway

<!-- constrained-by #decision-2-between-calls-and-connections -->
<!-- constrained-by #decision-5-who-may-call-by-a-permission -->

**One channel per API and kind of authorization.** One channel for the whole API would let the open health check of an API open its administrator's function.

| Route or method | Who may send |
|---|---|
| `NONE`, with an API key or without | `sendersAll` |
| `AWS_IAM` | Whoever has `execute-api:Invoke` |
| `JWT`, `COGNITO_USER_POOLS`, `CUSTOM` | `sendersUnread`: nobody can see from a state who gets a token |
| The function of a Lambda authorizer | `sendersAll`: it runs on the token of whoever comes |
| Any route of a private API | `sendersUnread` |
| Any route but `$connect` of a WebSocket API | That of `$connect` (inferred: the page speaks of Lambda authorizers only) |

- **What it delivers to:** the function of `integration_uri`, `uri` or the quick-create `target`; the VPC link (Decision 2); a queue or a topic by `integration_subtype`. An HTTP integration to a public address and a Cloud Map service get a note.
- **An OpenAPI `body`** is read where it is JSON. Otherwise the permission of the function names the API, and the channel is `sendersUnread`.
- **A resource policy** of a REST API may narrow the callers. It is not read, with a note. That errs toward reachable.
- **A missing permission** for the API does not close the way, as it may lie in another state. A stage that is missing and a default endpoint that is switched off do not either.

## Decision 7: Google Cloud

<!-- constrained-by #decision-5-who-may-call-by-a-permission -->
<!-- constrained-by ./compromise.md#s3c-generation-from-gcp -->

The same mistake exists there. The import writes a note, `that path is not modeled`, and a check says `met`. The channel's senders are those of `run.routes.invoke`; `allUsers`, `allAuthenticatedUsers` and `invoker_iam_disabled: true` give `sendersAll`. With ingress `internal` it is `sendersUnread`. A load balancer with a serverless network endpoint group follows Decision 2.

**Recommended: yes, as the last stage.** The language is the same, and the rule of Decision 4 already applies to these services from the first.

## Decision 8: what stays out

<!-- constrained-by #decision-6-api-gateway -->

- **Availability of an API.** The channels have no figure, as the queues have none, and nothing `requires` them. An API as a part that can fail needs the `ApiGateway` preset and an entry role, as load balancers got in P21. That is a stage of its own.
- **CloudFront, AppSync, Cognito triggers, S3 events, EventBridge rules, VPC Lattice.** Each needs a permission on the function, so it shows up as `sendersUnread` or `sendersAll` by Decision 5, and never silently.
- **What an API's own code does to a request**, such as a web application firewall or a throttle.

## Implemented (P54a)

<!-- derived-from #decision-2-between-calls-and-connections -->
<!-- derived-from #decision-3-a-caller-that-the-state-shows-in-part -->
<!-- derived-from #decision-4-a-caller-that-no-state-shows -->
<!-- constrained-by ./permission-questions.md#departures-from-decisions-9-and-10 -->

Branch `p54a-impl`, 2026-12-29: `sendersUnread`, `noUnseenCallers`, and Decisions 2, 3 and 4 in `resistsCompromise`, with permissions or without, and in `cannot(...).withFootholds(n)`. How to write them is in [language-reference.md](./language-reference.md#calls-through-the-provider), what is printed in [cli-reference.md](./cli-reference.md#compromise).

**One wide question.** A check that no set of takeovers reaches is asked again with all open at once: each channel with `sendersUnread`, each function that may have unseen callers, and each part on no network (P52e). Every rule only adds, so this is the widest reading. If the attacker now arrives, the check is `not decided`. Of what his way uses, each channel and function that can be closed again is left out, so the check changes with all that are named and with no fewer.

**Order of the reasons.** `unmet` comes first, then `the target attaches to no network` and `the origin reaches no component`, then the doubts. A target that may have unseen callers is named for them, not for its missing network.

**What is called.** An imported part (`terraform`, or `marked`) is, when its address is a Lambda function, a Cloud Run service or a Cloud Run function. The address wins over a `type` that an `override` gives. Without such an address its type decides: `"function"`, or one that extends `aws.Lambda`, `gcp.CloudRun` or `gcp.CloudFunctions`. A `marked` container that names no resource is called too, unless it is an `aws.EcsTask`, since the model does not say what it is.

### Departures from this memo

Each has a case in [`calls.infra`](../prototype/permissions/language/calls.infra) or [`calls.rs`](../crates/infracle-cli/tests/calls.rs). The user is to confirm them. Without 1 to 5, 8 and 11 a check says `met` wrongly.

1. **A relay that keeps the source, entered by a message.** Decision 2 says "as if he had connected to it", but a message has no address in the model. With `passthrough` nothing behind the relay would then admit him. The source is read as one that the model does not name: a firewall with `allowsAll` or a non-empty `allows` admits it, one with `allows: []` does not.
2. **An open channel no longer ends `the origin reaches no component` in an import** (S3a). One queue that anybody may send to, with no bearing on the target, turned `not decided` into `met`. That is against the rule of the [findings](#findings). It changes a sixth tracked check, which the memo did not count: `resistsCompromise(DbInstanceOrders, 1).from(Cidr192_168_0_0_16)` of `qsecure`, from `met` to `not decided`. A model with no imported function and no `sendersUnread` keeps its answer.
3. **Without any network, a `cannot` with footholds sends to open channels.** `cannot(Nil, "delete", Store).withFootholds(1)` was `met` beside an open API whose function may delete the store, when the model declares no `Network`. This also changes models without a new word.
4. **A channel that can be taken over is.** A function with a `deliversTo` of its own was a channel only: a message to it passed on, and never ran its code, whether a channel delivered the message or somebody put it there. This also changes models without a new word.
5. **Code on a relay calls what the relay forwards to,** whatever `senders` says. The memo speaks of the relay alone.
6. **`noUnseenCallers: false` on a function** takes it out of the claim of its account.
7. **The claim does not say to whom a function connects.** One without `attaches` that is taken over by a known caller may stand on any network, so it can still be `not decided (Fn attaches to no network)`.
8. **A relay that a message gets to and that has no `attaches`** makes the plain check `not decided` too. P52e has this doubt in the joined checks alone.
9. **`override X { sendersAll: true }`** over a generated `senders` beside `sendersUnread` is taken as the later word, and is no `InvalidClause`.
10. **The detour of P52e settles nothing any more.** A network with nothing leading to it says who connects to a function, and not who calls it.
11. **A relay that forwards straight to a function of an import calls it,** with no channel between, and so does the code on that relay. Decision 2 gave such a model a warning alone. But this is what the import writes for a load balancer whose target is a function, and with `noUnseenCallers` on the account the check was `met` while everybody could call the function through the balancer. Nobody connects to such a function, so the reading is never the wrong one. The warning `ConnectsToFunction` is left for functions that somebody wrote, whose verdict stays as it was.

### Limits of P54a

- A hand-written function is asked by what the model writes alone. A plain check with an unattached hand-written part that nothing calls is still read as out of reach, with the warning `Unattached`.
- **One case in which one caller more turns `not decided` into `met`:** a part that somebody wrote by hand, on no network and with nothing said of how it is entered, gets its first channel. That is the rule of [S3b](./compromise.md#additions-to-s3a) and P52e. The other is `the origin reaches no component`, which a new relay on a network that the origin reaches ends, and in a hand-written model a new open channel.
- **A build project and a Cloud Run job** are started by a permission and are not called. In a VPC a check may be `met` though somebody who may start one is in no model. A generated ECS service, a machine and a database keep the doubt of P52e.
- With `sendersUnread` the model says that somebody may send, and not whether that takes a takeover. The check is asked with nobody and with anybody.
- The import writes neither field yet: P54b.

### Checked

- **By hand:** 91 checks in `calls.infra` and 23 variants of the shop in `compromise_proto.py`, written from this memo: 67 of the checks before the code, the others for what the checks below did not see. Each of 22 rejected readings changes one of them.
- **At random:** `joined.py` draws functions of an import and by hand, on a network and on none, APIs, relays that a message gets to, relays that call, a store that only a called function gets to, unread senders and claims. `semantics.py` tries every set of holes. Compared are the verdicts, the minimal sets, each step of the chain, and the names of a reason: the check changes with those alone, and with one fewer it does not.
- **The rule of the findings:** one more channel, sender, relay, `sendersUnread` or mark, or one claim fewer, moves no verdict toward `met`, but for the two cases above, which are counted.
- **Mistakes planted in the code:** `mutants.py 'calls: *'`.

The commands and results are in [the README](../prototype/permissions/language/README.md#results-with-p54a-2026-12-29).

## Stages

<!-- derived-from #decision-2-between-calls-and-connections -->
<!-- derived-from #decision-3-a-caller-that-the-state-shows-in-part -->
<!-- derived-from #decision-4-a-caller-that-no-state-shows -->
<!-- derived-from #decision-5-who-may-call-by-a-permission -->
<!-- derived-from #decision-6-api-gateway -->
<!-- derived-from #decision-7-google-cloud -->

| Stage | Content |
|---|---|
| P54a | The language and both checks: Decisions 2, 3 and 4 |
| P54b | AWS functions: URLs, permissions and direct calls (Decision 5) |
| P54c | API Gateway, VPC links, and load balancers with a function as the target (Decisions 2 and 6) |
| P54d | Cloud Run and Cloud Run functions (Decision 7) |

Ahead of these stages, on 2026-12-29: a function fulfils its target group (Decision 2), so `check` takes the model. Since P54a the way in through a balancer of the state is read (departure 11). That a balancer of another state may forward to the same group is said in a note.

### How each stage is checked

- **The rule of the findings, on random states:** add a URL, a permission or a route, and no verdict may move toward `met`.
- **Against a second implementation:** `semantics.py` and `compromise_proto.py` get the rules of Decisions 2 and 3, written from this memo.
- **`probe.py --strict`** has to pass after P54c. The two hand-written forms of the old advice are shown there and not counted.
- **A state from a real `plan`** with every form above, made as `qsecure` was. The one tracked state with an API, `aws-serverless`, has invented values: its `integration_uri` is `mdf3v9m4`.
- **Mistakes planted in the code**, as in every stage since P49.
- **Cost, not tried yet.** A state where many roles have `lambda:*` gets a channel per function with all of them as senders, and each check with a function is asked twice. P54a times 200 functions and 200 roles against the budgets of [P49](./sat-performance.md) before the import writes any of it.
