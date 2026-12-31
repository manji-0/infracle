# Who may call a function (P54)

<!-- derived-from ./permission-questions.md#limits-of-the-join -->
<!-- constrained-by ./compromise.md#channel-rules -->
<!-- constrained-by ./compromise.md#additions-to-s3a -->
<!-- constrained-by ./permission-questions.md#departures-from-decisions-9-and-10 -->
<!-- constrained-by ./data-policies.md#decision-8-a-functions-resource-policy -->

Status: **the user took every recommended Decision (2026-12-29). P54a, P54b, P54c and P54d are implemented ([P54a](#implemented-p54a), [P54b](#implemented-p54b), [P54c](#implemented-p54c), [P54d](#implemented-p54d)), and the user confirmed their departures.** "Today" is the binary of `8a553fa`. [`prototype/callers/probe.py`](../prototype/callers/probe.py) reproduces every answer that this memo quotes.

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

Pages read on 2026-12-29 through a fetching agent. [`sources.py`](../prototype/callers/sources.py) looks for each on its page.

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
- **Corrected in P54c, and confirmed by the user on 2026-12-30:** such a policy may also add callers, so the import reads whom it allows for `AWS_IAM`. The `AWS_IAM` channel of a REST or WebSocket API is `sendersUnread` besides, as what runs may be an older deployment than the state shows. An `override` with `sendersUnread: false` settles it.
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

Each has a case in [`calls.infra`](../prototype/permissions/language/calls.infra) or [`calls.rs`](../crates/infracle-cli/tests/calls.rs). The user confirmed them on 2026-12-29. Without 1 to 5, 8 and 11 a check says `met` wrongly.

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
- The import writes no `sendersUnread` in this stage: P54b. It never writes `noUnseenCallers`, which is the user's word.

### Checked

- **By hand:** 91 checks in `calls.infra` and 23 variants of the shop in `compromise_proto.py`, written from this memo: 67 of the checks before the code, the others for what the checks below did not see. Each of 22 rejected readings changes one of them.
- **At random:** `joined.py` draws functions of an import and by hand, on a network and on none, APIs, relays that a message gets to, relays that call, a store that only a called function gets to, unread senders and claims. `semantics.py` tries every set of holes. Compared are the verdicts, the minimal sets, each step of the chain, and the names of a reason: the check changes with those alone, and with one fewer it does not.
- **The rule of the findings:** one more channel, sender, relay, `sendersUnread` or mark, or one claim fewer, moves no verdict toward `met`, but for the two cases above, which are counted.
- **Mistakes planted in the code:** `mutants.py 'calls: *'`.

The commands and results are in [the README](../prototype/permissions/language/README.md#results-with-p54a-2026-12-29).

## Implemented (P54b)

<!-- derived-from #decision-5-who-may-call-by-a-permission -->
<!-- constrained-by #decision-3-a-caller-that-the-state-shows-in-part -->
<!-- constrained-by #decision-4-a-caller-that-no-state-shows -->
<!-- constrained-by ./iam-import.md#the-action-table -->

Branch `p54b-impl`, 2026-12-29: `import terraform` reads who may call an AWS Lambda function. The code is [`channels/calls.rs`](../crates/infracle-core/src/terraform/channels/calls.rs).

### What is written

| Declaration | When | Name, label, `type` |
|---|---|---|
| The calls of a function | Somebody may call it by a permission or a right of the state, or the state shows a trace of a caller | `<Function>Calls`, `<address> (calls)`, `"call"`, with no `terraform` |
| A URL | Always, where its function is in the state. Otherwise it is listed as `not modeled` | From its address, `terraform`, `"url"` |

Each has a role of its readers, `<Name>Readers`, which the function fulfils. They are named last, so that no declaration of an earlier import changes its name.

**The senders,** in this order: `sendersAll: true` alone where anybody may call. Else `senders`, and `sendersUnread: true` beside them where the state shows a trace of a caller and not who it is. A note on the function lists the traces. The import never writes `noUnseenCallers`, which is the user's word, and that word settles no trace (Decision 4).

### Which rights call

| Action | Deed, on which channel | Remark |
|---|---|---|
| `lambda:InvokeFunction` | `write` on the calls | It proves the deed on the ARN of the function. On an alias or a version it is marked |
| `lambda:InvokeFunctionUrl` | `write` on the URL, and on the calls where they have a channel | Always marked, since a URL made after October 2025 asks for the other action too |
| `lambda:AddPermission` | `grant` on the calls and on each URL, beside that on the function | Whoever has it lets anybody call |
| `lambda:CreateFunctionUrlConfig` | `grant` on the calls | A URL of his own (*inference*) |
| `lambda:UpdateFunctionUrlConfig` | `grant` on the URL, and on the calls where they have a channel, marked | It turns the authorization off (*inference*) |
| `lambda:CreateEventSourceMapping`, on `"*"` only, and `lambda:UpdateEventSourceMapping`, on some mapping | `grant` on the calls | A source of events that he fills (*inference*) |
| `lambda:PutResourcePolicy` | none | It asks for `lambda:AddPermission` besides, which has the row |
| `lambda:InvokeAsync` | none | The operation of that name asks for `lambda:InvokeFunction` |

Whoever holds one of these rows on a channel is a sender of it, a `grant` included. An `Allow` counts whatever its condition says, but for the two keys below. A `Deny` counts where it has no condition and covers all that the `Allow`s of that principal give of the action, on the function or on its aliases and versions, each for itself.

**The two statements of an open URL.** The console and the CLI write `lambda:InvokeFunctionUrl` under `lambda:FunctionUrlAuthType: NONE`, and `lambda:InvokeFunction` under `lambda:InvokedViaFunctionUrl: true`.

- `lambda:InvokeFunction` under `lambda:InvokedViaFunctionUrl: true` lets nobody call directly. By an operator that asks for the key, `lambda:FunctionUrlAuthType` on this action lets nobody call at all: the [service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html) gives it no such key.
- `lambda:InvokeFunctionUrl` under `lambda:FunctionUrlAuthType` counts for the URLs of that authorization.
- **A URL that the state does not hold.** A statement or a right that counts by a URL only, where no URL of the state is the one: whom it names is a sender of the calls, and for `"*"` it is a trace. For `lambda:InvokeFunction` under `lambda:InvokedViaFunctionUrl` alone, only a URL that asks for no authorization, and that no whole policy closes, is the one. For `lambda:UpdateFunctionUrlConfig` any URL of the function is. A condition with a negated operator is not read and counts for every URL.
- **The marked deeds on the calls stay when the state gains the URL.** Otherwise `cannot(X, "write", <Function>Calls)` would move toward `met` by one URL more. A `Deny` without a condition of the same action takes them away. For `"*"` there is no such deed: the trace says it, and an open URL gives anyone the `write` on its own channel.

### Who the senders are

| In the state | Read as |
|---|---|
| A role that parts of the state take | Those parts. In addition a trace, where its trust lets in somebody else: an account, a role or a user, `"*"`, an identity provider that is not that of a cluster which takes it, a service that is none of the services of those parts; where the trust is not read; and where a state machine takes it, since whoever starts the machine makes it call |
| A role that no part takes | A trace |
| A user | The parts that hold a login of it, and always a trace: a person has one |
| A role of another account of the state, by its own right | As one of the same account, marked. The policy of an alias may lie anywhere |
| A policy on a role that is not in the state, on a user by a resource of its own, on a group, or on a permission set of IAM Identity Center | A trace, where it allows some call. A document that is not read allows everything |
| A policy of a role that the state gives as null or as no JSON | The role may call |
| A policy that is attached to nothing | Nothing |

**An `Allow` of the function's policy**, by an `aws_lambda_permission` or an `aws_lambda_resource_policy`, for some action of the rows above:

| Principal | Read as |
|---|---|
| `"*"`, or `NotPrincipal` | Anyone, with a note on a condition that is not read, `aws:PrincipalOrgID` among them. Where every condition is on a source key, as a service |
| A role or a user of the function's account | As by a right of its own; without one in the state, a trace |
| The function's own account | Nothing beside the policies of its roles |
| Another account, or a principal of one | A sender outside the state, as for a queue |
| A unique id, a federated or a canonical principal | A trace |
| A service, or `"*"` under source keys only | See below |

**A service.** Only conditions that ask for their key count, by an operator that is not negated, not `...IfExists`, not `ForAllValues` and not `Null`; and a value `"*"` narrows nothing.

- **No such condition:** anyone, with a note.
- **`aws:SourceArn` with a wildcard in it, and no account in it or a wildcard there** (`arn:aws:s3:::*`), and no other condition: anyone, since everybody may make such a resource. A text that is no ARN names something: a trace.
- **`aws:SourceArn` is a topic of the state** and the service is Amazon SNS: the topic delivers to the function, with a subscription in the state or without. Where the statement counts by a URL alone, it is a trace, on the channel of the URL or on the calls: a topic calls by no URL (*inference*), so the statement does not say who does.
- **`aws:SourceArn` is a target group of the state** in which the function is registered and to which a load balancer of the state forwards, and the service is Elastic Load Balancing: nothing more, since the way through the load balancer is read (P54a, departure 11).
- **Anything else** is a trace: a bucket, a rule, an API until P54c, `aws:SourceAccount` alone, an event source token.

**Traces that are no permission:**

- An `aws_lambda_event_source_mapping` that is not disabled, from anything but a queue of the state.
- An `aws_sns_topic_subscription` to the function from a topic outside the state.
- An `aws_lb_target_group_attachment` of the function, where no load balancer of the state forwards to the group.
- Any other resource, of whatever provider, whose attributes hold the ARN of the function, with a version or an alias perhaps: a bucket notification, a rule's target, an integration, a CloudFront distribution, the destination of another function. The rotation of a secret, the subscription filter of a log group and the hook of an ECS service are among them. Not those that only describe it or whose own role calls it, a list by type in the code (`INERT`): IAM, `aws_lambda_*`, SQS, SNS, KMS, CodeBuild, instances and launch templates, ECS task definitions, dashboards, log groups, SSM parameters, secrets with their versions and policies, and `local_*`.
- An `awscc_lambda_permission`, an `awscc_lambda_url` or an `awscc_lambda_event_source_mapping` that names the function, by its name alone too, or that does not say of which function it is. The import reads no resource of that provider.
- A permission, a policy or a mapping that does not say of which function it is, whom it lets in or what it allows, where the state gives a null or a text that is not read.
- A URL that does not say of which function it is.

### URLs

| `authorization_type` | Read as |
|---|---|
| `NONE` | Anyone, with a note where no statement of the state says so. Only an `aws_lambda_resource_policy` for the ARN of the URL (with the alias, for one on an alias), that is read and holds no `Deny` on a call, shows whom it lets in, and only while no other `aws_lambda_resource_policy` of the function, as for an alias, is unread or holds one; then the statements count, those of every other permission beside them |
| `AWS_IAM` | Whom the rights and the policy above name |
| Null, or another word | As `NONE`, and a condition on `lambda:FunctionUrlAuthType` counts for it whatever it asks |

An open URL gives `IdentityAnyone` the `write`, marked, and so does each channel that anyone may send to by the reading above.

### Names of a function

A name, a partial ARN or an ARN, each with a version or an alias, names the function whose name it is and whose Region and account it does not contradict. A bare name is read with the `region` of its resource, and without one names each function of that name. A null may be any function. A version or an alias is read as the function: event source mappings, subscriptions, target groups, permissions, policies and URLs alike.

### Checked

| Check | Result |
|---|---|
| [`callers.py`](../prototype/callers/callers.py): random states against a second reading in Python, written from this memo and the AWS pages without the Rust code | 60000 states, no difference beside the limits below, each of which is counted; no `met` where the state shows a caller. Seeds beside the first ones showed that one URL more settled who calls by a permission that names a topic and counts by a URL alone. It is a trace since, and drawn more often |
| The same script: one more URL, permission or right, for `resistsCompromise`, with permissions too, and `cannot`, with footholds too | 863000 questions, 122000 moves away from `met`, none toward it. One move from `unmet` to `not decided` is among the limits |
| [`tracked.py`](../prototype/callers/tracked.py): the same on each tracked state with a function | 4 states, 336 additions, 149456 verdicts, none toward `met` |
| [`mutants.py`](../prototype/callers/mutants.py): mistakes planted in the code | 65 mistakes: 63 seen, 51 of them by `callers.py` and the rest by a test. Two change nothing that is read, each with its reason in the script |
| [`terraform-function-calls`](../samples/terraform-function-calls/intent.infra): one function for each form, from `terraform` with mock providers ([source](../prototype/terraform/patterns/aws-function-calls/main.tf)) | 26 checks of who reaches it, and four of permissions |
| Every tracked state against the code before | Four files change, `aws-iam-escalation` and `aws-serverless` with their mocks. The others are byte for byte the same |

What the second reading does not cover: compute other than instances, functions and state machines, chains of `sts:AssumeRole`, boundaries, guardrails, `can`. [Senders of queues and topics](#senders-of-queues-and-topics) have a reading of their own.

### Departures of P54b

The user confirmed them on 2026-12-29. Without 1 to 9 and 11 a check says `met` wrongly.

1. **A role that somebody else takes is a trace**, and so is every user. The table of Decision 5 reads "roles of the state" as those of a queue, where such a role gets a note alone.
2. **A `grant` makes a sender**: `lambda:AddPermission`, the actions on URLs and those on event source mappings. For a queue only the resource policy counts a `grant` in `senders`, and the right of a role counts by the permission to send.
3. **What names the function calls it.** Decision 8 says that CloudFront, S3 events and the rest need a permission on the function. For a function at the edge the page asks for a trust of the role and for no such permission, and a notification may be in the state while its permission lies in another.
4. **An event source that is no queue of the state is a trace.** The memo does not name them.
5. **A topic that a permission names delivers to the function without a subscription.** As a trace, the subscription would have moved the check from `not decided` to `met`.
6. **A service with a source of any account is read as one without a source** (`arn:aws:s3:::*`).
7. **A URL that the state does not hold**, by a permission that counts for a URL alone.
8. **An alias in an event source mapping or a subscription.** The queue or the topic delivers to the function. Until now neither was read, a wrong `met` that had nothing to do with permissions.
9. **A URL without a known authorization counts as each kind**, and **a role whose policy the state gives as null or as no JSON may call.**
10. **A right by a URL is a marked deed on the calls** as well, so that a URL that the state gains takes nothing from a `cannot`.
11. **The list of types that name a function without calling it** (`INERT`) is a judgement of this stage. A type that calls and is on it would be a wrong `met`, as the rotation of a secret was at first; one that is not on it costs a trace at most.
12. **A right or a permission for the function counts for the URL on an alias**, and the other way round, toward reachable and marked.

### Limits of P54b

- **Five things turn `not decided` or `unmet` into `met`** though they are more in the state. They say who the caller is: the part that takes a role which nobody took; the load balancer that forwards to a target group; the topic that a permission names, or the queue that a mapping reads; the resource that a null named; and the whole policy that closes a URL without authorization. No URL, no permission and no right does.
- A role whose policy is not read is a sender, and its permission set has no deed for it, as before for every deed (a note says so). So `cannot(X, "write", <Function>Calls)` does not see it.
- **Read too wide, seen by the second reading:** a `Deny` of a role is not held against what the policy of the function gives that role by name. A `Deny` on `arn:aws:lambda:*` is not held against `lambda:UpdateEventSourceMapping` on `"*"`. An `Allow` of everything on `"*"` under `lambda:FunctionUrlAuthType` is a marked pattern, which covers a URL of the other authorization too. `lambda:UpdateEventSourceMapping` on the mappings of one Region counts for the functions of each. An `Allow` on `...:*:event-source-mapping:*` beside one on an alias that a `Deny` takes away still counts for the function. A permission that does not say of which function it is gives whom it names a marked `write` on the calls of each function that has a channel, so with permissions the check is `unmet` where the plain one is `not decided`. That goes when the named account is written no more, as where anyone may call the one function that names it.
- **Two `Deny`s that take a right away only together** are each held against all that the `Allow`s give, so the right counts: toward reachable, seen by the second reading.
- A `Deny` of the function's policy is not read (P50), nor a guardrail or a boundary of a caller: toward reachable.
- `aws:PrincipalOrgID` and every other condition on `"*"` is read as letting anyone call, as for queues.
- A bucket or a rule in `source_arn` is a trace, also where the state holds it. Whoever may write that bucket is not followed.
- **A wrong `met` through a queue or a topic** was left by P54b, as S3b read their senders more loosely. It is closed by [Senders of queues and topics](#senders-of-queues-and-topics).
- An `override const` of a function that lists its `fulfils` by hand leaves the new role `<Function>CallsReaders` without a member, and `check` says `RoleUnderfilled`. The role goes into the list, as `<Queue>Readers` does.
- An intent that names `<Function>Calls` stops loading (`UnknownReference`) when the state no longer shows a caller beside its URLs.
- Roles that take another role by `sts:AssumeRole` are followed by the checks with permissions. The plain check has a trace.
- `cost` asks for a `monthlyCost` of the channel of a URL, as of any component. It asks for none of `<Function>Calls`, which is a right and not a resource ([cost.md](./cost.md#missing-figures)).
- `drift` does not report a declaration `(calls)` of the model that the state no longer makes. It names senders that are gone, so the model is the wider one.

## Senders of queues and topics

<!-- constrained-by #implemented-p54b -->
<!-- constrained-by #decision-3-a-caller-that-the-state-shows-in-part -->
<!-- constrained-by ./compromise.md#s3b-generation-from-aws -->

P54b left a wrong `met`: whoever may send to a queue or a topic was read by S3b, more loosely than whoever may call a function, and a message that gets in runs the functions behind. The user decided on 2026-12-29 that the senders of queues and topics are read as the callers of a function are. `sendersUnread: true` is written beside `senders` where the state shows a trace, and a note on the queue or the topic lists the traces.

**Which rights send.** `sqs:SendMessage` and `sns:Publish`, and the actions after which their holder lets himself send: `sqs:SetQueueAttributes` and `sqs:AddPermission`, `sns:SetTopicAttributes` and `sns:AddPermission`. Those are the `write` and `grant` rows of the action table on a queue and a topic. An `Allow` counts whatever its condition says, with a note. A `Deny` counts where it has no condition.

**Who the senders are,** by a right of their own: the table [of the callers](#who-the-senders-are) holds row by row, but for a role of another account of the state. The state shows the policy of a queue or a topic whole, so such a role sends only where that policy lets it in as well, or is unknown (S3b).

**An `Allow` of the policy of the queue or the topic,** for one of these actions:

| Principal | Read as |
|---|---|
| `"*"`, or `NotPrincipal` | Anyone, with a note on a condition that is not read. Where every condition is on a source key, as a service |
| A role or a user of the account of the queue or topic | As by a right of its own; without one in the state, a trace |
| That account itself | Nothing beside the policies of its roles |
| Another account, or a principal of one | A sender outside the state, also where the state holds that role or a queue of that account. S3b left the account out where it has a queue in the state, so that one unused queue more turned `unmet` into `met` |
| A unique id, a federated or a canonical principal | A trace |
| A service, or `"*"` under source keys only | As for a function: anyone without a source that narrows it or with one of any account; for a queue, a topic of the state in `aws:SourceArn` delivers to it, with a subscription in the state or without; anything else is a trace |

**A policy that the state does not give,** by a null, or that is no JSON, is a trace. `""` is no policy, and a policy resource sets the whole policy, so a null of the queue beside it says nothing. A policy resource that does not say of which queue or topic it is, is a trace on each.

**The policy that AWS gives each topic** lets `"*"` publish under `AWS:SourceOwner`, the account of the topic. By the table it is a trace. Amazon SNS says that the key is ["set by some AWS services when they publish"](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html), and not whether a role of the account has it when it publishes.

**Traces that are no permission:**

- An `aws_sns_topic_subscription` that delivers to the queue from a topic outside the state, or one with the protocol `sqs`, or none, that does not name its endpoint. One without a protocol whose endpoint is a queue is read as `sqs`.
- Any other resource, of whatever provider, whose attributes hold the ARN of the queue or the topic: a bucket notification, a rule's target, an alarm, the destination or the dead-letter queue of a function or of an event source mapping. Not the types of `INERT`, as for a function. The URL of a queue names it as well.

**Dead letters.** A queue delivers to the queue that its `redrive_policy` names, or an `aws_sqs_queue_redrive_policy` for it, and a topic to the one that the `redrive_policy` of its subscription names: whoever puts a message into the first has it in the second. Pub/Sub is read so since S3c. Where the first is not in the state, it is a trace, and one that does not say to which queue is a trace on each queue. No page says whether the policy of the dead-letter queue is asked, so it is not.

### Limits of the senders

- **The policy that AWS gives each topic keeps every topic unread.** `noUnseenCallers` settles no trace, so a function behind a topic with that policy is never `met` until the user writes `override <Topic> { sendersUnread: false }`.
- A right of another state on a queue or a topic, of which this state shows nothing, is not doubted for the queue itself. For a function behind it `noUnseenCallers` is the word (Decision 4).
- A null in the `redrive_policy` of a queue or a subscription is read as none. The provider writes it where there is none.
- **Whoever may redirect dead letters is no sender.** By `sqs:SetQueueAttributes` on some other queue of the account, he points its redrive policy at this one and lets his message fail there: a queue takes the dead letters of [all source queues by default](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html). No page says which rights that asks for (*inference*). This is a wrong `met` that is left.
- A `Deny` of a role is not held against what the policy of the queue gives that role by name, as for a function.
- `cannot(X, "write", <Queue>)` reads the permission sets, in which a policy that is not read gives no deed, as before, and a note says so.
- Pub/Sub topics are read so since P54d ([publishers of a topic](#publishers-of-a-topic)).

## Specification of P54c

<!-- constrained-by #decision-2-between-calls-and-connections -->
<!-- constrained-by #decision-6-api-gateway -->
<!-- constrained-by #implemented-p54b -->
<!-- constrained-by #senders-of-queues-and-topics -->

What `import terraform` reads of API Gateway, settled on 2026-12-29 before the code. API means `aws_api_gateway_rest_api` (REST) or `aws_apigatewayv2_api` (HTTP and WebSocket).

**One correction of Decision 6.** It says that a resource policy is not read and that this errs toward reachable. For `AWS_IAM` it does not: ["either the IAM user policies or the resource policy must explicitly allow the caller"](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-authorization-flow.html) of the same account. So the policy adds callers, and its `Allow`s are read. Where a policy only takes callers away, as with `NONE`, it is still not read, with a note.

### Channels of an API

| Kind | Name, label, `type` | Its routes | Senders |
|---|---|---|---|
| Open | `<Api>Open`, `<address> (open)`, `"api"` | Authorization `NONE`, with an API key or without; null, empty or another word, with a note; and the function of a Lambda authorizer | `sendersAll: true` |
| IAM | `<Api>Iam`, `<address> (IAM)`, `"api"` | `AWS_IAM` | Whoever has `execute-api:Invoke` on the API, and whom the resource policy lets in, read as [the callers of a function](#who-the-senders-are) are. For what may still be deployed, see below |
| Token | `<Api>Token`, `<address> (token)`, `"api"` | `JWT`, `COGNITO_USER_POOLS`, `CUSTOM` | The functions of its Lambda authorizers, since they say who gets in, and `sendersUnread: true` |

- A channel is written only where one of its routes delivers to a part of the state. None has `terraform`.
- **What is deployed may not be what the state holds.** ["A deployment is a snapshot of your API configuration"](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-stages.html), and a REST API runs the one of its stage, so a method that asks for `AWS_IAM` in the state may be open still. The IAM channel therefore has `sendersUnread: true`, with a note, unless the API is an HTTP or WebSocket API of which the state holds a stage and each of them has `auto_deploy: true`. No attribute of `aws_api_gateway_deployment` says what it holds. `sendersUnread: false` is the user's word that it is deployed.
- **A private REST API** (`endpoint_configuration.types` holds `PRIVATE`): the open channel is `senders: []`, `sendersUnread: true` instead of `sendersAll`. The IAM channel is unread as well.
- **A WebSocket API:** every route has the kind of `$connect`, as authorization is ["performed only at connection time"](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-route-keys-connect-disconnect.html). Without a `$connect` route in the state, open. An authorization on another route is not read, with a note.
- `execute-api:Invoke` counts on any `arn:aws:execute-api:<region>:<account>:<api>/...` that may name a part of the API. A stage or a path in it is not read: toward reachable, and marked. `execute-api:ManageConnections` sends to the clients and calls nothing.
- **Whoever may change the API** is a sender of each of its channels, by a `grant`: `apigateway:POST`, `PUT` and `PATCH` on some `arn:aws:apigateway:<region>::/restapis/<api>...` or `/apis/<api>...`, and `apigateway:UpdateRestApiPolicy` for the IAM channel. The ARNs are those of the [service reference](https://servicereference.us-east-1.amazonaws.com/v1/apigateway/apigateway.json). He takes the authorization off, or calls by `TestInvokeMethod`, which asks for `apigateway:POST` (*inference*).

### Where it delivers

An integration belongs to a route: by `rest_api_id`, `resource_id` and `http_method` for REST, by `target: "integrations/<id>"` for V2.

| Integration | Delivers to |
|---|---|
| A URI that holds the ARN of a function of the state, of a version or an alias too; quick create, `target` of `aws_apigatewayv2_api` | The function |
| Amazon SQS: `integration_subtype` `SQS-SendMessage` with `QueueUrl`; a REST URI `...:sqs:path/<account>/<name>`, or `...:sqs:action/SendMessage` or `path//` with the URL of a queue in its parameters or templates | The queue. Where it does not say which, a trace on each queue |
| Amazon SNS: a REST URI `...:sns:...` with the ARN of a topic in its parameters or templates | The topic, and as for a queue |
| `connection_type: VPC_LINK` | The VPC link or the load balancer, below |
| Another AWS service, HTTP, Cloud Map, `MOCK` | Nothing, with a note for all but `MOCK`. A function that such a service calls has a trace of its own |

- **A stage variable in a URI** (`${stageVariables.x}`) names no function. The permission of the function that names the API is then a trace, as today.
- **An authorizer** of type `TOKEN`, `REQUEST` whose `authorizer_uri` holds the ARN of a function: the open channel delivers to it.
- **An OpenAPI `body`** of an API or of `aws_api_gateway_rest_api_put` that is JSON: each operation with `x-amazon-apigateway-integration` is a route, with the fields of the same names. Its `security`, else that of the document, says the kind: none or empty, open; a scheme with `x-amazon-apigateway-authtype: awsSigv4`, IAM; one of `type: apiKey` with neither that extension nor `x-amazon-apigateway-authorizer`, which only asks for an API key, open; any other, token. Of several alternatives the most open counts. A scheme with `x-amazon-apigateway-authorizer` that holds the URI of a function is an authorizer. Resources beside a body count as well, as either may be what is deployed.
- A body that is not JSON, or that is unknown: whatever function, queue or topic its text names has a trace, and so has each that names the API in a permission.
- **A route without an integration of the state**, an integration without a route: a route, and one of kind open, toward reachable, with a note.

### VPC links

- **`aws_apigatewayv2_vpc_link`** is a `Component` of `type: "vpc-link"` with `terraform`, `attaches` to its subnets, `guardedBy` its security groups as a load balancer has them, and `forwardsTo` the entry role of each load balancer of the state to which an integration through it leads. The load balancer is that of the listener in `integration_uri` (V2), or `integration_target` (REST). The channel delivers to a role of its own, `<Link>Entry`, which the link fulfils. A link that no integration uses is written without `forwardsTo`.
- **`aws_api_gateway_vpc_link`** (V1) has no network interface and no group in the state. The channel delivers to the entry role of the Network Load Balancers in `target_arns`, past their firewalls, with a note: API Gateway asks to ["turn off security group evaluation for PrivateLink"](https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-nlb-for-vpclink-using-console.html). The target sees ["always the private IP address of the Network Load Balancer"](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html), which is how the checks read a relay without a source on a network, with `keepsSource` too.
- An integration that names a load balancer or a Cloud Map service outside the state gets a note.

### Permission sets

| Action | Deed |
|---|---|
| `execute-api:Invoke` | `write` on the IAM channel, marked. The other channels give nothing by it |
| `apigateway:POST`, `PUT`, `PATCH`; `apigateway:UpdateRestApiPolicy` | `grant` on the channels, as above, marked |

An open channel gives `IdentityAnyone` the `write`, marked, as an open URL does. The rows go through `sources.py`.

### What it settles

- **The traces that go are those of one resource and one function.** A trace of P54b ends only where that very resource, an integration, an authorizer or an API with a quick create, was read as delivering to that very function, queue or topic. `aws_api_gateway_*` and `aws_apigatewayv2_*` are not of `INERT`: what is not read keeps its trace, a stage variable, a body that is no JSON, a URI that matches nothing.
- **A permission for `apigateway.amazonaws.com`** whose `aws:SourceArn` names one API of the state by its id: nothing more, where some channel of that API delivers to the function. Else a trace, as today. A wildcard in the id (`arn:aws:execute-api:<region>:<account>:*/...`) covers APIs that the state does not hold, so it stays a trace.
- **A permission without a source** stays `sendersAll`.
- Without a permission the channel stays as well (Decision 6).

**What moves a check toward `met`, though it is one resource more.** Each says who calls, where something open or unknown stood before:

1. An API, an integration or a route of an API that something named: its trace ends, and the channel says who calls.
2. A `$connect` route with an authorization, for a WebSocket API that had none in the state.
3. A route or a method with an authorization, for an integration that had none.
4. A stage with `auto_deploy: true`, for an HTTP or WebSocket API without a stage in the state.
5. A load balancer or a VPC link that a null named, or that an integration named before the state held it.
6. A route of a WebSocket API to an integration that had none: it asks for what `$connect` asks for, whatever its own authorization is.

Apart from the sixth, no open route does, and no permission and no right.

### Limits foreseen

- **The role in `credentials`** of an integration, which API Gateway takes, is a role that no part of the state takes: a trace on what it may send to or call. It stays, since any API of the account may be given that role.
- **An integration that an old deployment still has** and the state does not is not seen.
- **Cloud Map** names no part of the state, so whatever a VPC link reaches through it is not reached in the model. Measured: an ECS service that is registered there, behind an open route and a VPC link, is `met`, with `noUnseenCallers` or without, and only a note says so. It is the same for one behind a load balancer, as a generated service is no member of a target group ([Decision 1 of compute-roles.md](./compute-roles.md#decision-1-what-such-compute-is-in-the-model)). A role written by hand, which the service fulfils and the link forwards to, shows the way.
- `cost` asks for a `monthlyCost` of each channel of an API and of a VPC link, as they are billed. An API with two channels has its price on one and 0 on the other.

### Left out

Custom domains, base path mappings, usage plans and WAF: none closes a way, and none opens one that the API does not have. Mutual TLS and a switched-off default endpoint narrow, and are not read. The availability of an API is a stage of its own (Decision 6).

## Implemented (P54c)

<!-- derived-from #specification-of-p54c -->
<!-- constrained-by #implemented-p54b -->

Branch `p54c-impl`, 2026-12-29. `import terraform` writes who may call Lambda functions, queues, topics and load balancers through Amazon API Gateway, as [specified](#specification-of-p54c) but for the [departures](#departures-of-p54c). The language and the checks did not change. A state without a resource of API Gateway imports byte for byte as before.

### What is written for an API

- **Up to three channels for each API**, `<Api>Open`, `<Api>Iam` and `<Api>Token`, each with the role `<Channel>Readers` that the functions, queues and topics behind it fulfil. The entry role of a VPC link or of a load balancer stands beside it in `deliversTo`.
- **An `aws_apigatewayv2_vpc_link`** with the role `<Link>Entry`, where a channel leads to it.
- **They come after every other declaration of the resources**, and the names of what an earlier import wrote stay. The permission sets stay last.
- **A resource whose API delivers to nothing of the state** is listed under `// not modeled:`, as before. `aws_api_gateway_resource`, deployments, stages of a REST API and custom domains always are.
- **An integration that names a VPC link and whose API is not in the state** has an open channel of its own, `<Integration>Open`, unread, so that the load balancer is reached.
- `drift` compares the channels and the link by their labels, with what they deliver and forward to.

### When a trace ends

The code that reads an integration, an authorizer, a quick create or a document returns the pairs of that resource and what it delivers to, and the search for names of P54b leaves out those pairs and nothing else. A document is of a pair only where every text in it that names the function was read. A permission for API Gateway with the id of one API in its `aws:SourceArn` ends where what follows the id covers a route or an authorizer of that API that calls the function (departure 14), and nothing of the API is unread.

### Departures of P54c

The user confirmed them on 2026-12-30, and with them the correction of [Decision 6](#decision-6-api-gateway) and the six ways [toward `met`](#what-it-settles). Each reads more as reachable than the specification, but for 9, which leaves out a role that nothing uses, and 4, which says what an unread part does not make unread.

1. **The `security` of a whole document is not read, and such an operation is open.** The specification takes it where an operation has none. AWS: ["API Gateway doesn't use root level security defined in the OpenAPI specification"](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-known-issues.html). A note says so.
2. **A stage variable in a URI is a trace on each function that the rest of the URI allows**, and one for a queue on each such queue. The specification leaves that to the permission, which may lie in another state. A version or an alias by a stage variable names the function.
3. **The permission of an API of which something is not read stays a trace**: an integration by a stage variable, a route whose integration is not in the state, a `CUSTOM` route whose authorizer is not, a document that is not read. Something of the API may call the function by a way that asks for less.
4. **A null or an unmatched id widens.** A route that does not say to which integration it leads counts for each of its API. An integration to which no route surely leads is open as well. An integration, an authorizer or a document that does not say of which API it is leaves each API of its version unread, which keeps the traces of the permissions that name such an API (departure 3). It does not make their IAM channels `sendersUnread`: it opens no route that asks for IAM.
5. **A null URI is a trace** on each function, queue and topic, since the subtype of an HTTP API may be null as well. One that is not read is a trace on each function where the integration can only call one. An authorizer of type `TOKEN` or `REQUEST` without a URI is a trace on each function.
6. **A document that is not read, or not whole, is a trace on each function, queue and topic.** The specification asks for those that its text names. A queue by its path (`sqs:path/<account>/<name>`) and a stage variable are not found by a name.
7. **A VPC link that the state does not hold or does not name** leads to the load balancer that the integration names, else to each that it may be, past the firewall. So does a listener in a URI without a word of a link.
8. **Where an integration has several templates**, each has to say its queue or topic, else there is a trace on each. The request says which of them is used.
9. **`<Link>Entry` is written only where a channel leads to the link.** A role that nothing names would ask for a member without need.
10. **The policy of a private API** adds whom it names to the IAM channel, and anyone in it makes the channel unread, not `sendersAll`.
11. **The IAM channel of a WebSocket API is always unread.** The specification takes `auto_deploy: true` of its stages as proof that they run what the state holds. The page of the Terraform provider says of that attribute ["Applicable for HTTP APIs"](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/apigatewayv2_stage#auto_deploy-1), and no page of AWS that was read says that it works for others.
12. **A scheme that a document holds in the places of both versions** is read as the more open of the two. One with `awsSigv4` and an authorizer is a token.
13. **An API or a VPC link that is a `data` source** is read as one that is not in the state, as it does not show its routes, its subnets and its groups.
14. **A permission ends only for the way that it names.** The specification ends it where some channel of the API delivers to the function. What follows the id in its `aws:SourceArn`, `<stage>/<method>/<path>` or `authorizers/<id>`, has to cover a route or an authorizer of the state that calls the function. A stage is not compared. A path that the state does not show, as it lacks the `aws_api_gateway_resource`, is covered by a `*` alone.
15. **Two things of a document that the specification does not name.** The variables `${AWS::Partition}`, `${AWS::Region}` and `${AWS::AccountId}` are read as the place of the API: ["API Gateway resolves the variables when the API is imported"](https://docs.aws.amazon.com/apigateway/latest/developerguide/import-api-aws-variables.html). An operation with `x-amazon-apigateway-auth` of the type `NONE` is open, in any case of its letters: ["Values are case insensitive"](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-swagger-extensions-auth.html). The page does not say what holds beside a `security`, so the open one is taken.

### Limits of P54c

- The [limits foreseen](#limits-foreseen) hold.
- **What a client may choose.** Where no template fits the type of a request, API Gateway may pass its body on, and a request to Amazon SQS or Amazon SNS then names its destination itself. A template may also take it from a variable of its own. Neither is read.
- **`apigateway:DELETE` makes no sender.** To delete the route `$connect` of a WebSocket API takes its authorization away once somebody deploys it, for which `apigateway:POST` or `PATCH` is needed.
- **A `Deny` in the resource policy of an API is not read:** toward reachable, with a note.
- An integration of the provider `awscc` is seen where it holds the ARN of a function, a queue or a topic, as in P54b, and not where it names a queue by its path.
- **A scheme of `type: http`**, as `bearer`, without an authorizer is read as a token, so `not decided`. AWS says that `securitySchemes` [must be `apiKey`](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-known-issues.html), so it may protect nothing and the way may be open.
- `aws_alb` and `aws_alb_listener`, the other names of the types of load balancers, are not read by any stage, so a link to one gets a note.
- An intent that restates a function by `override const` has to list the new role in `fulfils`, as for the roles of P54b.

### Checked for P54c

| Check | Result |
|---|---|
| `crates/infracle-cli/tests/terraform_api.rs`: a table for each part of the specification, each row with the channels, and with the verdict where a wrong `met` is near | 22 tests |
| [`terraform-api-gateway`](../samples/terraform-api-gateway/intent.infra): one function for each form, from `terraform` with mock providers ([source](../prototype/terraform/patterns/aws-api-gateway/main.tf)) | 27 checks of who reaches it, and three of permissions. Two of its 24 functions keep a trace: one behind a stage variable, one with a permission for an API that is not in the state |
| `probe.py --strict` | Passes. Both functions behind an HTTP API are `unmet` |
| [`sources.py --rows`](../prototype/callers/sources.py): the rows against the service reference of AWS | 5 rows, 8 writing actions that act on an API, each with a row or a reason |
| `callers.py`, `senders.py`, 800 states each | No difference. No line of them changed: they draw integrations of an API that the state does not hold, whose traces stay |
| `tracked.py`, with the new state | 5 states, 792 additions, 499664 verdicts, none toward `met` |
| Every tracked state against the code before | `aws-serverless` and its mock change. Its integration has an invented URI, so the second function gets a trace as well, and two routes without an authorization get a note. The others are byte for byte the same |
| [`mutants.py`](../prototype/callers/mutants.py) | 82 mistakes in the code of the APIs, of which the tests see 79. The other three change no verdict, each with its reason in the script |
| [`apis.py`](../prototype/callers/apis.py): a second reading, written from this memo and the pages of AWS without the code. What it reads of the path in a permission, of parts that name no API, of a null URI, of a `$connect` without an API and of an unknown partition was changed afterwards by whoever had read the code | It found four ways to a wrong `met`, all corrected: the variables of AWS in a document, `none` in small letters, a `CUSTOM` route whose authorizer the state does not hold, an authorizer without a URI. A permission for a route or an authorizer that the state does not hold was the fifth (departure 14). Since then no wrong `met` in 40000 new states with 480000 verdicts |

## Specification of P54d

<!-- derived-from #decision-7-google-cloud -->
<!-- constrained-by #implemented-p54b -->
<!-- constrained-by #senders-of-queues-and-topics -->
<!-- constrained-by ./compromise.md#s3c-generation-from-gcp -->
<!-- constrained-by ./iam-import.md#the-action-table -->

Written on 2026-12-30, before the code. `import terraform` is to write who may call a Cloud Run service (`google_cloud_run_v2_service`) and a Cloud Run function (`google_cloudfunctions2_function`), and to read who publishes to a Pub/Sub topic as strictly. The language and the checks do not change. A state without these types imports byte for byte as before. "Service" below means both kinds, unless a rule names one.

**The rule of the [findings](#findings) stands above every line here:** what is not read, is null or may be of several is a trace, and no trace is left out in silence.

### What the pages of Google say

[`sources.py`](../prototype/callers/sources.py) is to look for each on its page.

| Fact | Source |
|---|---|
| Whoever calls a function of the 2nd generation needs `run.routes.invoke`, which "must be assigned on the Cloud Run service resource" | [Authenticate for invocation](https://docs.cloud.google.com/functions/docs/securing/authenticating) |
| `roles/cloudfunctions.invoker`: "2nd gen functions need the Cloud Run Invoker role instead" | [Roles](https://docs.cloud.google.com/iam/docs/roles-permissions/cloudfunctions) |
| `invoker_iam_disabled` "Disables IAM permission check for run.routes.invoke for callers of this service" | [Provider](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/cloud_run_v2_service) |
| "If ingress is set to internal, all public internet traffic is blocked before IAM is evaluated, even if the service is configured as public" | [Ingress](https://docs.cloud.google.com/run/docs/securing/ingress) |
| "IAM authentication still applies to requests reaching the service or instance endpoints from any of the preceding network ingress paths", load balancers among them | The same |
| `internal` lets in the VPC networks of the project, internal load balancers, and Cloud Scheduler, Cloud Tasks, Eventarc, Pub/Sub, Workflows and others of the project | The same |
| IAP on a load balancer "secures traffic only through the load balancer". IAP on the service covers "all ingress paths, including default run.app URLs and load balancers" | [IAP](https://docs.cloud.google.com/iap/docs/enabling-cloud-run), [on Cloud Run](https://docs.cloud.google.com/run/docs/securing/identity-aware-proxy-cloud-run) |
| Turning the invoker check off takes `run.services.update` and `run.services.setIamPolicy` | [Public access](https://docs.cloud.google.com/run/docs/authenticating/public) |
| "Automatic authentication and authorization mechanisms are available for App Engine Standard and Cloud Run functions endpoints hosted in the same project as the subscription" | [Push subscriptions](https://docs.cloud.google.com/pubsub/docs/create-push-subscription) |
| No condition on a grant to `allUsers` or `allAuthenticatedUsers` | [IAM conditions](https://docs.cloud.google.com/iam/docs/conditions-overview) |

No page says whether a policy on the function resource (`google_cloudfunctions2_function_iam_*`) that holds `run.routes.invoke` lets anybody call.

### The calls of a service

- **One channel for each service**, `<Service>Calls`, `<address> (calls)`, `type` `"call"`, with no `terraform`, and a role `<Service>CallsReaders` that the service fulfils, as [for a function of AWS](#what-is-written). It is written where somebody may call or the state shows a trace. Its declarations and their names come after every other, so that no name of an earlier import changes.
- `sendersAll: true` alone, or `senders` with `sendersUnread: true` beside them where there is a trace. A note on the service lists the traces. It replaces the note `that path is not modeled`.
- `drift` compares it by its label, and `cost` asks for no price, as for `<Function>Calls`.

**Open to anyone** is a service with `invoker_iam_disabled: true`, or one on which a grant that [counts](#which-grants-call) names `allUsers` or `allAuthenticatedUsers`. What follows depends on its ingress (`ingress`, `service_config.ingress_settings`):

| Ingress | Open to anyone | Not open |
|---|---|---|
| `INGRESS_TRAFFIC_ALL`, `ALLOW_ALL`, null or absent, any other word | `sendersAll` | The senders by the grants |
| `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`, `ALLOW_INTERNAL_AND_GCLB` | The senders by the grants, and a trace: whatever is in a network of the project, and a load balancer of another state. A load balancer of this state calls it, see [below](#load-balancers-in-front-of-a-service) | The same as above |
| `INGRESS_TRAFFIC_INTERNAL_ONLY`, `ALLOW_INTERNAL_ONLY` | The senders by the grants, and a trace: whatever is in a network of the project | The same as above |

Ingress takes no named caller away, whoever he is and wherever he calls from: toward reachable. `invoker_iam_disabled` that is null is `false`, since the provider writes null for what is not set.

### Which grants call

Every grant that the permission sets read (`GRANTS` of `iam_gcp.rs`) counts here, on the service, its project, a folder or the organization, by a role that is predefined, custom or basic, and by the default grants that the import assumes for a Compute Engine default account. A condition is not read: the grant counts, with a note. So do a grant on a project named by its number, a role whose content is not known, and a name that may be of several services, read as the permission sets read them.

| Permission | Deed on `<Service>Calls` | Remark |
|---|---|---|
| `run.routes.invoke` | `write` | Proven where the ingress lets anybody in and the grant is proven. Marked otherwise |
| `run.services.setIamPolicy` | `grant`, beside its deeds on the service | Whoever has it lets himself in |
| `run.services.update`, and `cloudfunctions.functions.update` for a function | `grant`, marked, where the service is open to anyone and its ingress is restricted | He opens the ingress |
| `cloudfunctions.functions.call`, for a function | none, and whoever holds it without a row above is a trace | It runs a function of the 1st generation; no page says that it does not run one of the 2nd |
| `cloudfunctions.functions.invoke`, `cloudfunctions.functions.setIamPolicy` | none, and no trace. A note where a grant on the function gives the first alone | The page says that the 2nd generation needs the Cloud Run Invoker role instead |

Whoever holds a row with a deed is a sender. A channel that is not written has no deeds.

**Which resource a grant is on.**

- `google_cloud_run_v2_service_iam_*`, and **`google_cloud_run_service_iam_*`**, which today the import does not read at all: both name a service of Cloud Run, and so the service below a function too, by `service_config.service`. Where the state does not give that, it is the name of the function, with `_` as `-` and in small letters; both are tried, and a difference that is not settled is read as `maybe`.
- The second type is added to `GRANTS` as well. So its grants give every other deed on a service that their role holds, as those of the first do. On the service below a function they give the calls, and marked what `run.services.update`, `delete` and `setIamPolicy` give on a service (*inference*: to change it changes the function).
- **On the function itself** (`google_cloudfunctions2_function_iam_*`): a role with `run.routes.invoke` gives whom it names a marked `write`, and he is a sender. `allUsers` and `allAuthenticatedUsers` there are a trace and do not open the service.
- A grant that does not say its role, its member or what it is on, or a `policy_data` that is null or no JSON, is a trace on every service that it may be on.

A deny policy is not held against a caller: toward reachable, as a `Deny` of the function's policy on AWS. The permission sets read it as they read every other.

### Who the callers are

| The grant names | Read as |
|---|---|
| `allUsers`, `allAuthenticatedUsers` | Anyone, see above |
| A service account that parts of the state run as, or may | Those parts, by the readers of P51 (`takers`), pods and logins included. And a trace where somebody else may act as it, see below |
| A service account of a project of the state, that no part runs as, but by which a push subscription, an `event_trigger` or an Eventarc trigger of the state calls | Nobody by this grant: what fires that resource is read where it calls. The traces below stay |
| Any other service account of a project of the state, that no part runs as | A trace |
| A service account of another project; a user, a group, a domain, a federated identity | A part outside the state that may be taken over, as for a topic (S3c) |
| An account that Google manages (a service agent) | A trace. Not by a grant that the import assumes and the state does not show |
| `deleted:...` | Nobody |
| Any other form, `projectEditor:` among them | A trace |

**Somebody else may act as an account** where the state shows it. Each is a trace on whatever the account may call:

- A grant on the account, or on its project, a folder or the organization, by which another member than the account itself holds `iam.serviceAccounts.getAccessToken`, `getOpenIdToken`, `signJwt`, `signBlob`, `implicitDelegation`, `actAs`, `setIamPolicy` or `iam.serviceAccountKeys.create`. Not where that member is only pods, which are senders themselves, nor for a grant that the import assumes.
- A `google_service_account_key` of it. Whoever is given the key by the state is a sender besides.
- Any other resource of the state, of whatever provider, whose attributes hold its email and which the import does not read as running as it: a v1 service, a function of the 1st generation, a workflow, a scheduler job, the configuration of an API gateway, a connection of BigQuery. Not those of a list by type (`INERT`): IAM, the account itself, its keys, and what is read below as calling by it: `google_pubsub_subscription` and `google_eventarc_trigger`.

### What calls a service without a grant in the state

A resource that names a service calls it, and the grant that it needs may lie in another state. As in P54b this is read whether there is one or not.

| In the state | Read as |
|---|---|
| A push subscription of a topic of the state whose `push_endpoint` is of the service | The topic delivers to it, as today, with an `oidc_token` or without |
| The same of a topic that is not in the state, or that does not say which | A trace on the service |
| A push subscription whose endpoint is null, or an address that may be of the service | A trace on each service that it may be |
| `event_trigger` of a function with a `pubsub_topic` of the state | The topic delivers to it, as today |
| Any other `event_trigger` | A trace: whoever writes the bucket, or the like |
| `google_eventarc_trigger` whose destination is the service | With a topic of the state in `transport`, for messages published to it, the topic delivers to it. Else a trace. One that does not say its destination is a trace on each service |
| Any other resource, of whatever provider, whose attributes [name the service](#how-a-resource-names-a-service): a scheduler job, a queue, a workflow, an uptime check, Firebase Hosting | A trace. Not those of `INERT`: IAM, monitoring dashboards, `google_cloud_run_domain_mapping`, network endpoint groups (below), `google_clouddeploy_*`, `google_network_management_connectivity_test`, `local_*`, outputs |
| `iap_enabled: true` on the service | A trace: whom IAP admits |

#### How a resource names a service

Every text of its attributes is searched, inside a longer text too, as the source of a workflow or a document, and one that is Base64 is decoded first. It names the service where it holds:

- the host of one of its addresses, with a scheme and a path or without;
- its full name, `projects/<project>/locations/<region>/services/<name>` or `.../functions/<name>`, by the id or the number of the project, or the form of the API of v1, `namespaces/<project>/services/<name>`;
- its short name in an attribute that is known to hold one: `destination.cloud_run_service.service` of `google_eventarc_trigger`, `config.rewrites.run.service_id` of `google_firebase_hosting_version` (without a region: `us-central1`), a `service_name` among the labels of a `monitored_resource`, and `cloud_run.service` and `cloud_function.function` of an endpoint group. The region and the project beside it are compared where they are given. A null in such an attribute, where its block is there, may be any service.

**A document that is not read is a trace on each service:** the `contents` of `google_api_gateway_api_config`, and `openapi_config` and `grpc_config` of `google_endpoints_service`, where one is null or, being Base64, does not decode to text.

**Addresses of a service.** Its `uri`, each of `urls`, for a function `url`, `service_config.uri` and `service_config.gcf_uri`, and any path under one. In front of the host there may be a tag, `<tag>---`. `https://<service>-<number>.<region>.run.app` is of the service of that name and region, whose project number the state may not give. Any other address is of a service only where it may be: `*.run.app` and `*.cloudfunctions.net` of one whose addresses the state does not give in full; and a host that is of neither, of every service, since it may be a domain of its own. A `google_cloud_run_domain_mapping` of the state settles that: to `spec.route_name`.

### Load balancers in front of a service

Today a backend service with a serverless network endpoint group is a role without a member, and `check` rejects the model (`RoleUnderfilled`).

- **A `google_compute_region_network_endpoint_group`** of the type `SERVERLESS` names a service by `cloud_run.service`, or a function by `cloud_function.function`, in its region and project. `cloud_run.service` names the service below a function too. That service fulfils the backend service (`google_compute_backend_service`, `google_compute_region_backend_service`) whose `backend.group` is the group.
- **With a `url_mask` and no name** it may be each service of its region and project: a trace on each, and a note. So it is with a name that is null.
  - Each of them fulfils the backend service, whose `needs` is their number (since 2026-12-31; before, none did, and `check` rejected the model). A request goes to the one service that its URL names, so no other stands in for one that is down, and `needs: 1` would give a wrong `met`.
  - A service that is not behind the load balancer is needed too then, which errs towards `unmet`. A note names those counted and says how to take one off.
  - With another group beside it, or instances, all the members of the backend service are needed.
  - One service alone is the member with `needs: 1`, and the backend service gets no note.
  - **Checked against the pages of Google on 2026-12-31:**
    - The mask takes the name from the URL: "The NEG extracts the service name from the request's URL" ([serverless NEG concepts](https://docs.cloud.google.com/load-balancing/docs/negs/serverless-neg-concepts)).
    - It reaches its own region alone: "Serverless NEGs can point only to serverless resources residing in the same region where the NEG is created" (same page). The same page wants the group and the service in one project, with a Shared VPC too.
    - No other service answers for one that is down: "even if your resource is returning errors, the load balancer continues to direct traffic to it" (same page). A URL that gives no name of a service, or one that does not exist, gets a 404 for Cloud Run and its functions ([troubleshooting](https://docs.cloud.google.com/load-balancing/docs/https/troubleshooting-ext-https-lbs)).
- **With several groups that each name a service** (one for each region), `needs` says how many of the services have to work, by what the state shows of when the load balancer leaves a region whose service fails. By default it leaves none, so each is needed: "even if your resource is returning errors, the load balancer continues to direct traffic to it" ([serverless NEG concepts](https://docs.cloud.google.com/load-balancing/docs/negs/serverless-neg-concepts)). Until 2026-12-31 the import wrote `needs: 1` always, a wrong `met`. Where `needs` is above 1, a note says why, and how to state the opposite.
  - **It can leave a region at all** only where all of these hold: the backend service is global; its `load_balancing_scheme` is `EXTERNAL_MANAGED` or `INTERNAL_MANAGED`; no global forwarding rule of the scheme `EXTERNAL`, or of none, leads to it by a proxy and a URL map (a classic load balancer); and IAP is not on it, with which outlier detection cannot be set and a cross-region internal load balancer takes one group alone.
  - **By Cloud Run service health** it leaves every region that fails, so `needs: 1`: every service behind it has a `readiness_probe`, and a `min_instance_count` of 1 or more, of the service or of the revision ([service health](https://docs.cloud.google.com/run/docs/configuring/configure-service-health)). With several containers the probe has to be on the one with `ports`. A service without a probe counts as healthy when it fails, so one of them is not enough. The state shows both of the newest revision alone, so not where `traffic` gives a named one (`TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION`, or a `revision`) a `percent` above 0; one that is not given is 0. Not where a group has a tag or a `url_mask`, nor for a function, whose state shows no probe, nor where the state does not have the group or the service of some backend.
  - **By outlier detection** it leaves as many of the `n` services as `max_ejection_percent` covers whole: `n * share / 100`, rounded down, and at least one stays needed. Where two or more of the services may then fail and two or more are still needed (four regions and a share of 50), the role has `interchangeable: true` ([replicas.md](./replicas.md#language-additions)). With two regions the share has to be 50, as in the [example of Google](https://docs.cloud.google.com/load-balancing/docs/https/setup-global-ext-https-serverless). A share that the state does not give covers none: Google gives 50 as the default, and the provider 10. One of `enforcing_consecutive_errors` and `enforcing_consecutive_gateway_failure` has to be above 0, or both not given, since Google and the provider each have one of the two on by default.
- **The load balancer `requires` the backend service** as it does today. It `forwardsTo` it only where it lets somebody in whom nothing else lets in, since IAM is asked behind a load balancer as well: for some service that fulfils it, all of these hold.
  1. The service is open to anyone.
  2. Its ingress lets the load balancer in: any ingress but the `internal only` ones, which let in one of an internal scheme alone.
  3. IAP is not on the backend service: a block `iap` with `enabled: true`. With IAP on, and the first two, there is a trace on the service: whom IAP admits.
- Where it does not forward to such a backend service, a note says why. A backend service with instances as well forwards as today.
- `google_compute_region_network_endpoint_group` leaves `// not modeled:` where it is read so.

A part that a relay forwards to is called by it (P54a, [departure 11](#departures-from-this-memo)), so nothing in the checks changes.

### Publishers of a topic

[Senders of queues and topics](#senders-of-queues-and-topics) left Pub/Sub as S3c reads it. It is to be read by the tables above, with `pubsub.topics.publish` in the place of `run.routes.invoke`:

- **Every grant type** of the permission sets counts. S3c reads neither folders, nor organizations, nor `google_project_iam_policy`, nor `google_pubsub_subscription_iam_policy`.
- **`pubsub.topics.setIamPolicy`** is a new row: `grant` on the topic. Whoever holds it is a sender.
- **Who the publishers are:** the table [of the callers](#who-the-callers-are), row by row, with `sendersUnread` for a trace. A service agent, as the writer of a log sink, is a trace: S3c left it out as the platform.
- **What names the topic** is a trace: a bucket notification, a log sink, a scheduler job, `ingestion_data_source_settings` of the topic itself, and every other resource of a type that is not `INERT`, whose attributes hold its full name or, in an attribute that is known to name a topic, its short name. Not a subscription, a trigger or a grant.
- **Dead letters:** a subscription whose topic is not in the state and whose dead letters go to a topic that is, is a trace on that one. That Pub/Sub asks for a right of its service agent there is not read.
- **Pull subscriptions** keep the reading of S3c for who receives, with the grant types above.

### Added after the second reading

The second reading was written from the sections above and the pages of Google. It found where they are narrower than the pages. What follows adds to them, and wins where it differs.

**Rights.**

| Permission | Read as |
|---|---|
| `resourcemanager.projects.setIamPolicy`, `.folders.`, `.organizations.`, that covers the project of the service or topic | Whoever holds it is a sender: it ["allows the user to grant all other permissions"](https://docs.cloud.google.com/resource-manager/docs/access-control-proj). No deed on the channel: the permission sets have its `grant` on the `Account`. It is a right to act as each account of the project too |
| `iam.serviceAccounts.getOpenIdToken` on an account | Whoever holds it has a marked `write` on each `<Service>Calls` on which that account has one, and is a sender: a caller has to ["provide an ID token"](https://docs.cloud.google.com/functions/docs/securing/authenticating). It gives nothing else, as before |
| `pubsub.topics.update` | A marked `write` on the topic: a [transformation](https://docs.cloud.google.com/pubsub/docs/smts/smts-overview) that a topic has rewrites each message |
| `pubsub.subscriptions.update`, on a subscription or its project | The same on the topic of the subscription (*inference*) |

Whoever holds a row with a deed is a sender, as above. The channels of the calls and the topics have their `account`, and `shareable: true`, without which a `grant` says nothing.

**Traces.**

- A `google_privileged_access_manager_entitlement` whose roles hold a permission that calls or publishes, or that lets one act as an account that may, on whatever its `parent` covers: whoever is eligible may ask to be ["granted the roles"](https://docs.cloud.google.com/iam/docs/pam-overview). One that does not say its roles is a trace on each service and topic, and so is one that does not say its parent, where its roles hold such a permission.
- IAP on a backend service in front of a service, open to anyone or not, where the ingress lets that load balancer in: IAP calls [by an account of its own](https://docs.cloud.google.com/iap/docs/enabling-cloud-run), whose grant may lie elsewhere.
- `config.rewrites.function` of `google_firebase_hosting_version`, on each function of that name.
- `serverless_deployment.resource` of an endpoint group, on each service of that name in its region and project, or on each of them where it is null. It gives no `fulfils`.
- The `oidc_token.audience` of a push subscription that names a service, where the subscription pushes to an address that is not of that service: whoever receives it has a token for the service (*inference*).

**Settled where the text left two readings.**

- A custom role whose `permissions` are null holds every permission. The permission sets read it so too.
- `<project>@appspot.gserviceaccount.com`, and each other account of a domain of Google that is of no project of the state, is a trace. `principalSet://cloudresourcemanager.googleapis.com/...` is a form that may cover any account of what it names: a trace.
- `google_endpoints_service` is a trace on each service where neither of its documents is read.
- An address of an unknown domain is a trace on every service in a push subscription alone.
- A null member is a trace only where the role calls, publishes or is not known.
- A `data` source is no caller.

**Two more exceptions** to the rule of the findings beside the list below: an authoritative binding or policy of a project that leaves out its default account, which takes the assumed Editor away, and that of the Google APIs Service Agent; and a resource that shows a project of the state, whose accounts are then no strangers but a trace (`unmet` becomes `not decided`).

**A limit:** the legacy Cloud Build account may publish by a role that Google grants it. Whoever may start a build acts as it, which only the checks with permissions follow.

### What moves a check toward `met`, though it is one resource more

Each says who calls, where something unknown stood before.

1. A part that runs as an account which no part ran as.
2. A topic, a subscription or a domain mapping that something named before the state held it.
3. A resource that a null named.
4. A `google_project` that gives the number, or the folder, by which a grant is placed elsewhere.
5. A push subscription or a trigger that calls by an account which nobody used.
6. A service that a name, or an address, surely is of, where it might be of several before.

No grant, no load balancer and no other service does.

### Limits foreseen

- **`google_cloud_run_service` (v1) and `google_cloudfunctions_function` (1st generation)** are not modeled, as today. As a holder of an account and as what names a service they are traces.
- `default_uri_disabled`, Cloud Armor, custom audiences and IAM conditions on `request.host` and `request.path` are not read: toward reachable.
- Who is in a network of the project is a trace under a restricted ingress, also where the state holds the machine.
- Dialogflow calls services of its project [without a grant](https://docs.cloud.google.com/dialogflow/cx/docs/concept/webhook). Where the state shows none of it, `noUnseenCallers` is the word.
- A user of a load balancer without an open IAM policy still needs the grant, which is read as calling from anywhere.
- Route actions with weighted backend services are not read, as today: a note.
- Cloud Run jobs, worker pools and instances have no channel. `run.jobs.*` keeps its rows.
- Who may point a push subscription or a trigger at the service with an account that may call acts as that account (`actAs`), which is a trace.

- **An account that a person uses beside a part or a push subscription** is no trace, unless the state shows a right to act as it: as for a role of AWS that a part takes.
- **Many services will stay unread.** An Editor of the project holds `run.routes.invoke` and `iam.serviceAccounts.actAs`. One that is an account without a part, as that of a CI, is a trace on each service and topic of the project; so it is with a role of AWS that has `lambda:*`. `override <Service>Calls { sendersUnread: false }` settles it. How many checks of the tracked models change by it is to be counted before the stage is merged, and the user decides.

### Checks for P54d

**One reading of the grants.** S3c has its own list of grant types, which is why it misses folders and organizations. The reading of the permission sets is to be shared, not a second one extended. A permission that the projection of the role data (`gcp_predefined_roles.tsv`) lacks would read as held by no role, so the projection is made again and its test asks for each new permission. The second reading takes the roles from the whole map, `prototype/permissions/templates/data/gcp-predefined-roles.tsv`.

As for P54b and P54c: a table test for each part of this section; a sample from `terraform` with mock providers, one service for each form; a second reading, `prototype/callers/gcp.py`, written from this section without the code, on random states; the rule of the findings on random and tracked states; planted mistakes; every tracked state against the code before, with each difference explained; the rows through `sources.py`.

## Implemented (P54d)

<!-- derived-from #specification-of-p54d -->
<!-- constrained-by #implemented-p54b -->

`import terraform` writes who may call a Cloud Run service and a function of the 2nd generation, reads who publishes to a Pub/Sub topic as strictly, and reads a serverless network endpoint group behind a load balancer. The language and the checks did not change.

### What is written for a service

- **`<Service>Calls`** and its role, after every other declaration of the resources; the permission sets stay last. The names of an earlier import stay. A principal that only calls is declared after the channels.
- **On a topic**, `sendersUnread: true` beside its `senders` where the state shows a trace. One note on the topic or the service lists every trace.
- **A service behind an endpoint group** fulfils the backend service. The load balancer `requires` it, and `forwardsTo` it only where the service is open to anyone and nothing in front of it asks. Else a note says why: `it lets nobody in to ...`.
- **Permission sets** get `write(<Service>Calls)` and `grant(<Service>Calls)`, `write(<Topic>)` and `grant(<Topic>)`. The channels of the calls and the topics have `account` and `shareable: true`, so that a `grant` on them counts.

The code is `crates/infracle-core/src/terraform/iam_gcp/holders.rs` (who holds a permission: the reading of the permission sets, run once before the topics are declared), `iam_gcp/calls.rs` (the rows), and `pubsub/`: `who.rs` (the callers), `callees.rs` (services, their addresses and ingress), `named.rs` (what names them) and `groups.rs` (endpoint groups).

### Departures of P54d

Each is where the specification is silent, or where the code reads more as reachable than it. The user confirmed all 18 on 2026-12-30, and with them the [changed verdicts](#changed-verdicts-of-p54d).

1. **`write` on the calls is proven only where the state shows `INGRESS_TRAFFIC_ALL` or `ALLOW_ALL`.** A null or an unknown word reads as open to a caller, and does not prove that he gets in.
2. **The deeds on a function by the service below it come from every grant on that service**, one on its project included, and all are marked. The specification names them for a grant on the service itself.
3. **An account that a part only may run as, and none surely does, is a trace as well.** The part is a sender beside it.
4. **A Compute Engine default account that the import assumes to hold Editor, and as which no part runs, is a trace** on each service and topic of its project, where a grant names it or gives a right on the accounts of the project. The specification leaves out the agents of Google under such a grant, and this account is none.
5. **The older service agents**, `service-<number>@<service>.iam.gserviceaccount.com`, are accounts that Google manages.
6. **A scheduler job or a Dialogflow webhook that does not say what address it calls** is a trace on each service.
7. **Anyone who may open the ingress of a service that is open to anyone but for that** (`allUsers` with `run.services.update`) gives `sendersAll`.
8. **A name that surely is of one service is not of those that it only may be of.** An endpoint group that may be of one service alone gets it as a member, and there is a trace beside. `iap` without a value for `enabled` does not count as on.
9. **An Eventarc trigger stays under `// not modeled:`** unless it delivers a topic of the state. One for other events is a trace on the topic of its `transport` too. A null `dead_letter_topic` is a trace on each topic, and so is one on each service where the state does not say whether an event triggers a function.
10. **A topic whose project the state does not give is read as of any**, and a grant that may name several topics counts for each.
11. **One grant can move a check from `unmet` to `not decided`.** What anyone may call names no principal, and a user is a part of the model only by a channel that names him. So a grant to `allUsers` can take him out of it, and with him what his own rights let him do in a check with permissions. The specification says that no grant moves a check toward `met`. The trace on what he may act as stays, so it does not get to `met`. `tracked.py` found two such checks on an earlier form of `gcp-run-calls`, and finds none now.
12. **Whoever may make ID tokens of an account is a sender, and the trace that somebody else may act as the account stays.** The specification says the first in one section and the second in another.
13. **A folder or an organization that the state does not place may be above a project** also for an entitlement and for a grant that does not say to whom, as the permission sets read it for every other grant.
14. **A grant that does not say to whom, of a role that only lets one act as an account, is a trace** on what that account calls or publishes. The specification asks for a trace where the role calls, publishes or is not known.
15. **A right on the accounts of a project, or on an account that the state does not say, reaches each account that a grant of the state names,** also one that no `google_service_account` declares and as which nothing runs: `<project>@appspot.gserviceaccount.com` too. [P51c](./compute-roles.md#what-it-still-gets-wrong-1) listed it as a known wrong `met`, and it is not of services alone: whoever held the token creator role on the project could not take on such an account, so a `cannot` on a bucket that the account may write was `met`. The set of such an account has no `trusts: []` any more, as one of the state: the grant says who acts as it.
16. **A project that the state shows only by the email of an account may lie below a folder or an organization,** and may have a number that no project of the state has. So a grant there reaches that account, marked, as it reaches one of a project whose place the state does not give (departure 13). A deny policy does not. No default account and no agent is made up for such a project, and an agent of Google lies in a project of Google.
17. **A key that does not say of which account may be one of the default account** whose email the state does not give.
18. **A credentials file, or a key, is of an account that only the `policy_data` of a whole policy names,** too. Before, a part that is given one was not read as holding it, services or not.

**A mistake of P47 that the stage found.** `folders.setIamPolicy` and `organizations.setIamPolicy` gave no direct `grant` on a project that only may lie below, against [iam-import.md](./iam-import.md), so a `cannot` on it was `met`. They do now, and the senders read these rights the same way. `folders.setIamPolicy` on an organization still does not cover a project that the state proves to be right below it. No tracked state changes by it.

### Limits of P54d

- The [limits foreseen](#limits-foreseen-1) hold. How many checks change is under [Changed verdicts](#changed-verdicts-of-p54d).
- **A backend service whose only backend is a group with a `url_mask` and no name, where the state has no service of its region and project,** has no member, and `check` rejects the model (`RoleUnderfilled`), as for a group of machines that the state does not have. A service of another state behind such a group is not counted, and no note says so.
- **What the import does not see of a load balancer that leaves a region** ([rule](#load-balancers-in-front-of-a-service)):
  - Outlier detection counts as leaving the region at once and for every request. Google says that some requests still reach the service that fails, and that it does not find a region that answers but slowly.
  - A chance of ejection (`enforcing_...`) of 1 counts as one of 100.
  - Google does not say how `max_ejection_percent` rounds. It is rounded down, which errs towards `unmet`.
  - A classic forwarding rule that only another state has is not seen, and Google does not say whether Cloud Run service health works with IAP, which is read as no.
  - No page that was read says what a load balancer does when a whole region is down. It is read as a service that fails.
  - Where one service of three reports no health and there is no outlier detection, each of them is needed, though the load balancer leaves the other two. This errs towards `unmet`.
- **ID tokens are followed for one step.** Whoever makes those of an account that itself calls only by the ID tokens of another gets nothing by it but a trace on what that one calls.
- **A firewall that names a service account by its email is a trace on what that account may call or publish to**, as any resource beside `INERT`. It lets nobody act as the account. So `sendersUnread` comes from it on many topics of `pgsecure`, where another trace stands beside it each time.

- **A default account that nothing of the state runs as** is a trace only where a grant gives a right on it or on the accounts of its project (departure 4). Where it is reached by a right to set a policy alone, whoever holds that is a sender already. Where nothing reaches it, it gets no permission set, so no `cannot` can name it. That a machine of another state runs as it says `noUnseenCallers`.
- **A grant on a service whose name is null counts for every service,** also one of another region than the grant's. This reads more as reachable: a wrong `unmet` is possible there, and no wrong `met`.

### Changed verdicts of P54d

**No check that the repository tracks changes its verdict:** 13 `// expect:` checks on models from these states (11 of `terraform-pubsub-secure`, 2 of `terraform-memorystore`) and the eight of `p45-checks`.

As those ask little of who calls, both imports were asked who reaches each service and topic at 0 and 1 parts, and which permission set may write or delete it, with one foothold and without. Two states move:

| State | As imported | With `noUnseenCallers: true` on the account |
|---|---|---|
| `pgsecure`, 778 answers | 9 `met` become `not decided`: five topics at 0 parts, four of them with permissions as well | 57 `met` become `not decided`: 9 on who reaches it, 8 of those with permissions, 40 `cannot(...).withFootholds(1)` |
| `gcp-iam-escalation`, 112 answers | 6 `met` and 9 `not decided` become `unmet` | 2 `met` become `not decided`, 14 `met` and one `not decided` become `unmet` |

- **In `pgsecure` one trace is on every service and topic but `open`:** the account `shop-ci`, an Editor of the project, as which no part of the state runs. It would do alone. Beside it are Editor's right to act as the accounts, two service agents of Google, and three firewalls that hold an email.
- **In `gcp-iam-escalation` every `unmet` comes from `ops@example.com`,** who holds the token creator role on the project. He may make ID tokens of `deployer`, so he may call the service, and only so is he a part of the model that may be taken over, for one part. So he gets into the service. As the default account, an assumed Editor, he may also change the service and delete the topic. Of the 24 `cannot(...).withFootholds(1)` that move, with the claim and without, 12 ask for each. Neither way was new to the state, and the model did not have him. The two `not decided` are the check at 0 parts, by `deployer`, without a part. `shareable` moves none of them.
- **`gcp-cloudrun-sql` cannot be compared.** The model that the import wrote before does not pass `check`.
- `override <Channel> { sendersUnread: false }` settles a channel, once somebody has looked these callers up.

### Checked for P54d

| Check | Result |
|---|---|
| `crates/infracle-cli/tests/terraform_run_calls.rs`: a table for each part of the specification, each row with the channel, and with the verdict where a wrong `met` is near | 23 tests, 25 with P58 |
| [`terraform-run-calls`](../samples/terraform-run-calls/intent.infra): one service or function for each form, from `terraform` with mock providers ([source](../prototype/terraform/patterns/gcp-run-calls/main.tf)) | 27 checks of who reaches it and three of permissions. Eight are `met`: a private service behind a load balancer and one behind a push subscription among them |
| `terraform_pgsecure.rs` | The 49 rewrites of a grant, a subscription or a service, each with the lines that it changes, written again from the output. A script compared them with those before the stage: no topic lost a sender or `sendersAll` without getting `sendersUnread`. Read by hand in part |
| Every tracked state against the code before | Of the 34 states tracked before, 30 are byte for byte the same, exit code and messages included. The other four: `pgsecure`, `gcp-iam-escalation` and its mock get the channels, traces and deeds; `gcp-cloudrun-sql` gets the member of its backend service, and its load balancer, in front of a service that asks IAM, forwards no more |
| [`tracked.py --google`](../prototype/callers/tracked.py): one more grant, key, trigger, name or push on each tracked state | 4 states, 592 additions, 709228 verdicts, none toward `met`. With `--aws`, 792 additions, none toward `met`. The rule was not asked on random states of Google Cloud |
| [`mutants.py`](../prototype/callers/mutants.py) `run:` | 96 mistakes in the new code, and four more with P58, which the tests see. The tests see all, eleven only after rows were added for them. `gcp.py` by itself sees 73 on 4000 states. It fails on a verdict or a caller nearer `met` alone, so a mistake that reads too much as reachable is for the tests |
| [`sources.py`](../prototype/callers/sources.py): `--pages` and `--rows-google` | Each quote of Google Cloud stands on its page. 13 permissions that the import reads, 27 that change a service, a function or a topic, each with a row or a reason |
| `probe.py --strict` | Passes |
| Import of a large state | 300 services, each with an account, two grants, a topic and a push subscription: 2.0 s, and 1.3 s before the stage. With an endpoint group and a backend service for each: 3.0 s, and 1.8 s before. The output grows from 1.8 MB to 10.7 MB, since each of the 100 accounts that may call every service is a sender of each |

| [`gcp.py`](../prototype/callers/gcp.py): a second reading, written from the specification and the pages of Google by an agent that did not see the code | 242 states by hand with 384 answers, none wrong. 40000 random states, 510115 decisions, 20000 of them drawn after the last correction: none where the import is nearer `met` than the reading, 2526 where it reads more as reachable. In each state one thing more is added, and no verdict moves toward `met` but by the exceptions above |

**What the second reading found.** The comparison corrected both sides.

- **In the import:** departures 15 to 18. A function known by its address with the number of the project had its other address read as somebody else's. A key that names its account by the short name was not seen. An ID token of a default account was not followed. A part that runs as the default account did not count as a receiver of a pull subscription. The Editor that the Google APIs Service Agent is assumed to hold hid the trace of what the state gives it.
- **In the reading:** a permission of Cloud Functions, granted on the service below a function, gives nothing on the function. An entitlement whose roles are known to call nothing is no trace, whatever its parent.
- **Two choices of the reading are turned to the import's** in this comparison (`--narrow`). `shared-host`: `<region>-<project>.cloudfunctions.net` with the path of another function names that one alone, and not each function of the region. `idle-default`: the limit above on a default account that nothing runs as.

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
| P54b | AWS functions: URLs, permissions and direct calls (Decision 5). [Implemented](#implemented-p54b) |
| After P54b | [Senders of queues and topics](#senders-of-queues-and-topics), and no price for a right to call |
| P54c | API Gateway, VPC links, and load balancers with a function as the target (Decisions 2 and 6). [Implemented](#implemented-p54c) |
| P54d | Cloud Run and Cloud Run functions, publishers of Pub/Sub topics, serverless endpoint groups (Decision 7). [Implemented](#implemented-p54d) |

Ahead of these stages, on 2026-12-29: a function fulfils its target group (Decision 2), so `check` takes the model. Since P54a the way in through a balancer of the state is read (departure 11). That a balancer of another state may forward to the same group is said in a note.

### How each stage is checked

- **The rule of the findings, on random states:** add a URL, a permission or a route, and no verdict may move toward `met`.
- **Against a second implementation:** `semantics.py` and `compromise_proto.py` get the rules of Decisions 2 and 3, written from this memo.
- **`probe.py --strict`** has to pass after P54c, and does. The two hand-written forms of the old advice are shown there and not counted.
- **A state from a real `plan`** with every form above, made as `qsecure` was. For an API it is [`aws-api-gateway`](../prototype/terraform/patterns/aws-api-gateway/main.tf) and for Google Cloud [`gcp-run-calls`](../prototype/terraform/patterns/gcp-run-calls/main.tf), as `aws-serverless` has invented values: its `integration_uri` is `mdf3v9m4`.
- **Mistakes planted in the code**, as in every stage since P49.
- **Cost.** A state where many roles have `lambda:*` gets a channel per function with all of them as senders, and each check with a function is asked twice. P54a times 200 functions and 200 roles against the budgets of [P49](./sat-performance.md) before the import writes any of it. P54b: the import of such a state takes 2.4 s, and took 5.0 s before the stage. A plain check of one function takes 0.6 s with the import's channels.
