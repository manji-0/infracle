"""Does some check see a mistake in how the import reads who calls a function (docs/callers.md, Implemented (P54b) to (P54d))?

Each of MISTAKES is put into a copy of the crates, one at a time, and asked of callers.py, senders.py and apis.py beside this file,
and of the tests of the import. It says which of them saw it: what the tests alone see, no draw reaches. Fails when none
does, and when the code without a mistake is seen by one.

Run from the repository root:  python3 prototype/callers/mutants.py [--jobs N] [--list] [--tests | --draws] [PART OF A NAME...]
--tests: the tests alone, which is quicker. --draws: the second readings alone.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "permissions", "language"))
import import_mutants as M  # noqa: E402  the copies and the builds

C, W, R, I = "channels/calls.rs", "channels/who.rs", "channels.rs", "iam_aws.rs"
G, K, E, L, Q = "pubsub/groups.rs", "pubsub/callees.rs", "pubsub/named.rs", "pubsub/who.rs", "pubsub.rs"
H, S = "iam_gcp/holders.rs", "iam_gcp/calls.rs"
A, N, B = "channels/apis.rs", "channels/apis/integration.rs", "channels/apis/body.rs"
MISTAKES = {
    # What a statement counts for.
    "a call by the URL alone is a direct one": (C, "            via || c.key == ", "            false && via || c.key == "),
    "an authorization type does not matter to a direct call": (C, "via || c.key == \"lambda:functionurlauthtype\"", "via"),
    "a statement counts for a URL of any authorization": (C, '                c.key != "lambda:functionurlauthtype"\n', '                true || c.key != "lambda:functionurlauthtype"\n'),
    "a condition with IfExists asks for its key": (C, '        && !c.operator.ends_with("IfExists")\n', ""),
    "a negated condition asks for its key": (C, '    !c.operator.contains("Not")\n        && ', "    "),
    "a resource of another provider calls nothing": (C, "            if !is_inert(ty) {\n", '            if ty.starts_with("aws_") && !is_inert(ty) {\n' ),
    "a bare name in a resource of another provider names nothing": (C, "        if let Some((_, key)) = of_one {", "        if let (Some((_, key)), false) = (of_one, true) {"),
    "a topic calls by a URL": (C, "            if c.target == Target::Calls {\n                delivered", "            if true {\n                delivered"),
    # Rights.
    "a grant makes no sender": (C, "let mine = |r: &&Row| r.target == c.target && matches!(r.deed, Deed::Write | Deed::Grant);", "let mine = |r: &&Row| r.target == c.target && matches!(r.deed, Deed::Write);"),
    "a grant of the policy lets nobody call": (C, "                r.target == c.target\n                    && matches!(r.deed, Deed::Write | Deed::Grant)", "                r.target == c.target\n                    && matches!(r.deed, Deed::Write)"),
    "a Deny with a condition denies": (C, "of(Effect::Deny).filter(|st| st.condition.iter().flatten().next().is_none());", "of(Effect::Deny).filter(|_| true);"),
    "a Deny on a part of what is allowed denies all": (C, "Match::covers_every_of(st.resource.as_ref(), &allows, &t, true)", "st.resource.as_ref().is_none_or(|m| m.covers_some(&t, true))"),
    "a right on an alias calls nothing": (C, "    let rest = [function, part].into_iter().filter(|a| *a != own);", "    let rest = [function].into_iter().filter(|a| *a != own);"),
    "whoever starts a machine is nobody": (W, "compute.is_some_and(|c| c.target == Target::StateMachine)", "false && compute.is_some_and(|c| c.target == Target::StateMachine)"),
    "a trust for others is not seen": (W, "            if let Some(who) = others {\n", "            if let (Some(who), false) = (others, true) {\n"),
    "a trust for anybody is not seen": (W, 'return Some("its trust lets anybody take it".to_string());', "continue;"),
    "a trust that is not read is none": (W, 'return Some("its trust is not read".to_string());', "return None;"),
    "a role that nobody takes calls nothing": (W, "} else if by.is_empty() {\n", "} else if false {\n"),
    "a user has no person": (W, "        if r.tf_type == USER {\n", "        if false && r.tf_type == USER {\n"),
    "the policies of groups are not read": (W, '["aws_iam_user_policy", "aws_iam_group_policy"]', '["aws_iam_user_policy"]'),
    "the policies attached to groups are not read": (W, '            ("aws_iam_group_policy_attachment", "policy_arn"),\n', ""),
    "a role of another state has no policy": (W, "            if !of_role(r) {\n", "            if false && !of_role(r) {\n"),
    "a policy that is not read allows nothing": (W, "            _ => vec![iam::allow_everything()],", "            _ => Vec::new(),"),
    # The policy of the function.
    "a service is nobody": (W, "        for who in service {\n", "        for who in service.iter().take(0) {\n"),
    "a service without a source is a trace": (W, "        let mut open = sources.is_empty() && others.is_empty();", "        let mut open = false;"),
    "a source of any account is a trace": (W, "                open = true;\n", '                out.way.traces.insert(format!("{trace} for any"));\n'),
    "a source account alone says who": (W, "        if sources.is_empty() && !others.is_empty() {\n", "        if false && sources.is_empty() {\n"),
    "a source that the state does not follow is nobody": (W, '                out.way.traces.insert(format!("{trace} for {source}"));\n', "" ),
    "a group is carried without a load balancer": (W, "        self.p.is_forwarded_to(&tg.address) && calling", "        true && calling"),
    "a group is carried without the function": (W, "calling.is_some_and(|all| all.contains(&&tg.address))", "calling.is_some()"),
    "a topic that a permission names is not followed": (W, "                out.topics.push(topic);\n", "                let _ = topic;\n"),
    "another account is nobody": (W, "                out.way.senders.outside.insert(account);\n", "                let _ = account;\n"),
    "a principal that the state does not hold is nobody": (W, "                        out.way.traces.insert(trace);\n                    }\n", "                        let _ = trace;\n                    }\n"),
    "a unique id is nobody": (W, '            } else if !is_account(account) {\n                out.way\n                    .traces\n                    .insert(format!("{owner} lets {who} {verb} it"));\n', "            } else if !is_account(account) {\n"),
    "a federated principal is nobody": (W, "        for who in federated.iter().chain(canonical) {\n", "        for who in federated.iter().chain(canonical).take(0) {\n"),
    "anyone in an organization is nobody": (W, "        out.way.senders.all = true;\n        let keys", "        out.way.senders.all = st.condition.iter().flatten().next().is_none();\n        let keys"),
    "a permission that does not say of what is of nothing": (C, '                Names::Maybe => "does not say of which function it is",', "                Names::Maybe => continue,"),
    "a permission that does not say what allows nothing": (C, '                Names::Yes if unsaid => "does not say whom it lets do what",\n', ""),
    "a policy that is not read lets nobody in": (C, '                out.insert(p.address.to_string(), "holds a policy that is not read");', ""),
    # URLs.
    "a URL without authorization is closed": (C, "            c.way.senders.all = true;\n        }\n    }\n\n    /// The resources that hold a part", "        }\n    }\n\n    /// The resources that hold a part"),
    "a URL that does not say how it authorizes asks for it": (C, 'if c.target == Target::Url && auth != Some("AWS_IAM") && !policy.known {', 'if c.target == Target::Url && auth == Some("NONE") && !policy.known {'),
    "a whole policy closes no URL": (C, 'auth != Some("AWS_IAM") && !policy.known {', 'auth != Some("AWS_IAM") {'),
    "a URL that the state does not hold is none": (C, "                self.by_unseen_url(&mut c, &holders, &loose);\n", ""),
    "a URL that does not say of what is of nothing": (C, "                c.way.traces.extend(self.of_other_urls(function));\n", ""),
    "a URL that may be of another function settles a trace": (C, "function_of(ids, u).is_some_and(|of| of.address == f.address)", "url_names(u, f) == Names::Yes"),
    "an authorization that is not known is another one": (C, '    auth.filter(|a| ["NONE", "AWS_IAM"].contains(a))', "    auth"),
    "a URL that its policy closes settles a trace": (C, " && !policy_of(ids, u).known,", ","),
    "a right to open a URL is none where the state holds none": (C, '        "lambda:UpdateFunctionUrlConfig" => Some((*a, Deed::Grant)),', '        "lambda:UpdateFunctionUrlConfig" => None,'),
    "a right by a URL gives no deed on the calls": (I, "in given.into_iter().filter(|_| !is_anyone)", "in given.into_iter().take(0).filter(|_| !is_anyone)"),
    "a right by a URL stays beside its Deny": (I, "denies.map_or(&[][..], Vec::as_slice)", "denies.map_or(&[][..], |_| &[][..])"),
    "an unread policy of a role allows nothing": (W, "            if own.iter().any(|p| p.unread) {\n", "            if false && own.iter().any(|p| p.unread) {\n"),
    # Traces.
    "a rotation of a secret does not call it": (C, '    "aws_secretsmanager_secret",\n', '    "aws_secretsmanager_",\n'),
    "what names a function does not call it": (R, "    calls::name_it(ids, functions, &resources, &read.read, &mut traces);\n", ""),
    "a dashboard calls it": (C, '    "aws_cloudwatch_dashboard",\n', ""),
    "a destination of a function does not call it": (C, '"aws_lambda_function_event_invoke_config"', '"aws_lambda_function_event_invoke"'),
    "a group that nothing forwards to calls nobody": (C, "        if is_read || !of_functions {\n", "        if is_read || !of_functions || on.is_some() {\n"),
    "a group that may hold the function does not": (C, '                Names::Maybe => format!("{} does not say what it puts in its group", a.address),', "                Names::Maybe => continue,"),
    "a source of events that is no queue is none": (R, "                    of.insert(format!(\n                        \"{} gives it what {} holds\",", "                    drop(format!(\n                        \"{} gives it what {} holds\","),
    "a disabled mapping delivers": (R, 'if m.attrs.flag("enabled") == Some(false) {', "if false {"),
    "a topic of another state sends nothing": (R, '                        of.insert(format!("{} sends to it", s.address));\n', "                        let _ = of;\n"),
    # Senders of queues and topics (docs/callers.md).
    "only the send is a right on a queue": (R, "matches!(r.deed, Write | Grant) && r.target == target", "matches!(r.deed, Write) && r.target == target"),
    "a policy of a role that is not read sends nothing": (R, "            allowed |= policy.unread;\n", ""),
    "a policy that the state does not give is none": (R, "        if unknown {\n            let trace", "        if false {\n            let trace"),
    "a role of another account needs no word of the queue": (R, "|a| !elsewhere || unknown || admitted(a)", "|_| true"),
    "a policy without its holder lets nobody send": (R, "            if write_actions(c.kind).any(allowed) {", "            if false && write_actions(c.kind).any(allowed) {"),
    "a Deny of a policy without its holder is not read": (R, "!allowed.is_empty() && !denied.into_iter().any(denies)", "{ let _ = (&denied, denies); !allowed.is_empty() }"),
    "a topic that the policy of a queue names delivers nothing": (R, "                delivered.extend(found.topics.iter().map(|t| (*t, address)));\n", ""),
    "what names a queue is lost": (R, "        c.way\n            .traces\n            .extend(traces.remove(address).unwrap_or_default());\n", ""),
    "a topic elsewhere sends nothing to a queue": (R, "                of.insert(format!(\"{} sends to it\", s.address));\n            }\n            continue;", "                let _ = of;\n            }\n            continue;"),
    "a subscription without its endpoint is none": (R, '(protocol == "sqs" || protocol.is_empty()) && s.attrs.text("endpoint").is_none()', "false"),
    "dead letters are not delivered": (R, "            Some(from) if !channels[from].readers.contains(&to) => channels[from].readers.push(to),\n            Some(_) => {}", "            Some(_) => {}"),
    "dead letters from elsewhere are not seen": (R, '                of.insert(format!("{} sends its dead letters to it", r.address));\n', "                let _ = of;\n"),
    "the redrive policy of a subscription is not read": (R, '        all.push((s, of_topic(s.attrs.text("topic_arn"))));\n', "        let _ = (s, &of_topic);\n"),
    "the redrive policy as a resource is not read": (R, '        all.push((r, of_queue(r.attrs.text("queue_url"))));\n', "        let _ = (r, &of_queue);\n"),
    "a queue is the one whose name goes on with .fifo": (C, '        !longer && !rest.starts_with(".fifo")', "        !longer"),
    "the dead-letter queue of a function is not seen": (C, '        "aws_lambda_function" => "dead_letter_config",\n', '        "aws_lambda_function" => "none",\n'),
    "a topic delivers to a topic": (W, 'is("sns.amazonaws.com") && at.tf_type != "aws_sns_topic"', 'is("sns.amazonaws.com")'),
    "a queue is not named by its URL": (C, 'f.arn().into_iter().chain(f.attrs.text("url"));', "f.arn().into_iter();"),
    "a policy of no queue is of none": (R, "stray.next().is_some()", "(false && stray.next().is_some())"),
    "a redrive to no queue goes nowhere": (R, "        let Some(named) = named else {\n            for c in channels.iter().filter(|c| c.kind == Kind::Queue) {", "        let Some(named) = named else {\n            for c in channels.iter().filter(|_| false) {"),
    "a subscription without a protocol does not reach a queue": (R, 'matches!(protocol, "sqs" | "lambda" | "")', 'matches!(protocol, "sqs" | "lambda")'),
    # APIs (docs/callers.md, Specification of P54c).
    "api: an authorization that is not known is IAM": (A, "kind: kind.unwrap_or(Kind::Open)", "kind: kind.unwrap_or(Kind::Iam)"),
    "api: a token is IAM": (A, '"JWT" | "CUSTOM" | "COGNITO_USER_POOLS" => Some(Kind::Token)', '"JWT" | "CUSTOM" | "COGNITO_USER_POOLS" => Some(Kind::Iam)'),
    "api: an API is found in any Region": (A, "a.id() == Some(id) && near", "a.id() == Some(id) && (near || true)"),
    "api: an API that the state does not hold closes a trace": (A, "parts.filter(|_| api.is_some())", "parts.filter(|_| true)"),
    "api: a route that does not say is of no integration": (A, "            _ => out = Named::Maybe,\n", "            _ => return Named::No,\n"),
    "api: an integration without a route is not open": (A, "        if !sure {\n            self.notes", "        if false {\n            self.notes"),
    "api: every route of a WebSocket API asks for itself": (A, "            kinds.clear();\n            if !sure {\n", "            if sure {\n                return kinds.into_iter().collect();\n            }\n            if !sure {\n"),
    "api: a WebSocket API without $connect is not open": (A, "        if !connects {\n", "        if false {\n"),
    "api: a variable in an API leaves its permission read": (A, "        at.unread |= !found.maybe.is_empty();\n", ""),
    "api: an integration of no API leaves each API read": (A, "            let kinds = self.kinds(r, api);\n            if api.is_none() {\n", "            let kinds = self.kinds(r, api);\n            if false {\n"),
    "api: an authorizer of no API leaves each API read": (A, "            let api = api_of(&self.apis, r);\n            if api.is_none() {\n                self.leave(r);\n            }\n            if let Some(uri)", "            let api = api_of(&self.apis, r);\n            if let Some(uri)"),
    "api: a route without its integration leaves the API read": (A, "                self.leave(at);\n", ""),
    "api: a permission ends though something is unread": (A, "                && !a.unread\n", ""),
    "api: a permission ends for any API": (A, "                && a.at.id() == Some(id)\n", ""),
    "api: a permission ends in any account": (A, "                && same(own, account)\n", "                && (true || same(own, account))\n"),
    "api: a permission ends in any Region": (A, "                && same(r, region)\n", "                && (true || same(r, region))\n"),
    "api: a permission ends for any function": (A, "*of == to && is_by(by, door)", "(*of == to || true) && is_by(by, door)"),
    "api: a permission by the URL ends as well": (W, 'at.tf_type != "aws_lambda_function" || calls::is_direct(st)', "true || calls::is_direct(st)"),
    "api: an authorizer asks for a token": (A, 'self.take(by, "", api, &[Kind::Open], &[door], &found);', 'self.take(by, "", api, &[Kind::Token], &[door], &found);'),
    "api: an authorizer sends nothing": (A, "way.senders.parts.extend(&api.authorizers);", ""),
    "api: a quick create is not read": (A, 'r.attrs.text("target").filter(|_| is_api(r))', 'r.attrs.text("target").filter(|_| false)'),
    "api: a body that is not read is none": (A, "                    self.leave_document(r, api);\n                }\n", "                }\n"),
    "api: a body that is not whole is": (A, "            if read.unread {\n", "            if false {\n"),
    "api: a hidden body is none": (A, "                if text.is_some() || is_hidden {\n", "                if text.is_some() {\n"),
    "api: a name elsewhere in a body is no trace": (A, "self.names(t, d) && !is_used(t)", "self.names(t, d) && !is_used(t) && false"),
    "api: a body that is not read leaves its permission read": (A, "Some(api) => self.out.at(api, false).unread = true,", "Some(_) => {}"),
    "api: a REST API runs what the state holds": (A, 'api.attrs.text("protocol_type") == Some("HTTP")', 'api.attrs.text("protocol_type") != Some("WEBSOCKET")'),
    "api: a WebSocket API runs what the state holds": (A, 'api.attrs.text("protocol_type") == Some("HTTP")', 'api.attrs.text("protocol_type").is_some()'),
    "api: one stage that deploys is enough": (A, "        && mine.all(is_auto)", "        && mine.any(is_auto)"),
    "api: no stage is needed": (A, "        && mine.clone().any(|s| api_id(s).is_some())\n", ""),
    "api: a stage of no API is of none": (A, "stages.filter(|s| api_id(s).is_none() || api_id(s) == api.id())", "stages.filter(|s| api_id(s) == api.id())"),
    "api: whoever gets a token is known": (A, '                    why.push("whoever gets a token that it takes may call it");\n', ""),
    "api: a private API is closed": (A, 'types.contains(&"PRIVATE")', 'types.contains(&"none")'),
    "api: a private API is open to anyone": (A, "                way.senders.all = false;\n                why.push(closed);\n", "                why.push(closed);\n"),
    "api: a right makes no sender": (A, "            by_right(reader, channel, &holders, &loose, &mut way);\n", ""),
    "api: a policy without its holder lets nobody call": (A, "    for l in loose {\n", "    for l in loose.iter().take(0) {\n"),
    "api: the resource policy adds nobody": (A, "                    by_policy(reader, channel, &mut way, notes);\n", ""),
    "api: a policy that is not read adds nobody": (A, "    if texts.iter().any(|(_, text)| is_unread(text)) {\n", "    if false && texts.iter().any(|(_, text)| is_unread(text)) {\n"),
    "api: the policy in a body is not read": (A, "            out.extend(policy.map(|p| (r, Some(p.to_string()))));\n", "            let _ = policy;\n"),
    "api: a Deny in a policy is not noted": (A, "            out.denies.push(owner.address.clone());\n            out.known = false;\n", ""),
    "api: the short form of a policy is of another API": (A, 'p.starts_with("execute-api:")', 'p.starts_with("none:")'),
    "api: a path with a colon is no part of an API": ("compute_aws.rs", "    let most = if is_api { 6 } else { usize::MAX };", "    let most = if is_api { usize::MAX } else { usize::MAX };"),
    "api: who changes the policy sends nothing": (A, '                on("apigateway:UpdateRestApiPolicy", whole.clone());\n', ""),
    "api: who changes a part of the API sends nothing": (A, '            on(action, format!("{whole}/{ANY}"));\n', ""),
    "api: who changes the API itself sends nothing": (A, "            on(action, whole.clone());\n", ""),
    "api: a right is proven": (I, "                if x.target == Target::Api {\n", "                if false {\n"),
    "api: a stage variable calls nobody": (N, "                out.maybe.push((&f.address, VARIABLE));\n", ""),
    "api: an alias by a variable is of no function": (N, "if may(arn) || may(name) || alias {", "if may(arn) || may(name) {"),
    "api: a URI that is encoded names nothing": (N, "self.function(&decoded(named), Some(region), &mut out)", "self.function(named, Some(region), &mut out)"),
    "api: a null URI calls nobody": (N, "        let Some(uri) = i.uri else {\n            self.every(&mut out);\n", "        let Some(uri) = i.uri else {\n"),
    "api: a URI that is not known calls nobody": (N, '            _ if ty.as_deref() == Some("AWS_PROXY") => self.every_function(&mut out),\n            _ => self.every(&mut out),', "            _ => {}"),
    "api: a service by a variable is none": (N, "if is_open(service) => self.every(&mut out),", "if is_open(service) => {}"),
    "api: a queue that is not said is none": (N, "            out.maybe.extend(all.map(|q| (&q.address, EVERY)));\n", "            let _ = all;\n"),
    "api: a topic that is not said is none": (N, "            out.maybe.extend(all.map(|t| (&t.address, EVERY)));\n", "            let _ = all;\n"),
    "api: one template speaks for all": (N, "        self.templates.iter().map(|t| vec![*t]).collect()", "        vec![self.templates.clone()]"),
    "api: a queue by a path is of any account": (N, "like(account, own.get(4)) && ", ""),
    "api: a queue by a path with a variable is sure": (N, "match [region, account, name].iter().any(|t| is_open(t)) {", "match false {"),
    "api: a queue by a path is not read": (N, "false => out.to.push(Dest::Part(&q.address)),", "false => {}"),
    "api: a VPC link leads nowhere": (N, "            out.to.push(Dest::Entry(&link.address));\n", ""),
    "api: a VPC link has no load balancer": (N, "            out.links.push((link, behind));\n", "            let _: Vec<&Address> = behind;\n"),
    "api: a first VPC link leads nowhere": (N, "                    out.to.push(Dest::Entry(&b.address));\n", ""),
    "api: a VPC link that is not known leads nowhere": (N, "        out.to\n            .extend(all.into_iter().map(|b| Dest::Entry(&b.address)));\n", "        let _ = all;\n"),
    "api: a load balancer that is not said is none": (N, "all.filter(|b| may(b) && self.p.has_entry(&b.address))", "all.filter(|b| may(b) && false)"),
    "api: a VPC link without its network": (A, '["subnet_ids", "security_group_ids"],\n            notes,', '["subnet_ids", "no_group_ids"],\n            notes,'),
    "api: a group of a VPC link carries nobody": ("security.rs", "            carriers.entry(g).or_default().push(own);\n        }\n    }\n\n    let compute", "            let _ = (g, own);\n        }\n    }\n\n    let compute"),
    "api: the security of a document counts": (B, "            return (Kind::Open, why);", "            return (if why.is_some() { Kind::Iam } else { Kind::Open }, None);"),
    "api: the narrowest alternative counts": (B, "all.max_by_key(|(kind, _)| *kind)", "all.min_by_key(|(kind, _)| *kind)"),
    "api: a key is an authorization": (B, "        true => Kind::Open,\n        false => Kind::Token,", "        true => Kind::Token,\n        false => Kind::Token,"),
    "api: a scheme that the document lacks is a token": (B, "                    return (Kind::Open, Some(why));", "                    return (Kind::Token, Some(why));"),
    "api: a scheme in two places is the narrower": (B, "        .max()\n}", "        .min()\n}"),
    "api: an authorizer in a document is not read": (B, "authorizer.and_then(|a| text(a, \"authorizerUri\"))", "authorizer.and_then(|a| text(a, \"none\"))"),
    "api: a reference that leads out is none": (B, "        let Some(item) = follow(doc, item) else {\n            out.unread = true;\n", "        let Some(item) = follow(doc, item) else {\n"),
    "api: a permission ends for any route": (A, "*of == to && is_by(by, door)", "*of == to"),
    "api: a stage may hold a slash": (A, "is(at, PART) && *c != '/'", "is(at, PART)"),
    "api: ANY is any word": (A, '        "ANY" => METHODS.to_vec(),', '        "ANY" => vec![PART],'),
    "api: a path that is not known is any": (A, '.unwrap_or(HIDDEN)', '.unwrap_or("/{any+}")'),
    "api: an authorizer that the state does not hold is read": (A, "                self.leave(r);\n            }\n            self.routes.push", "            }\n            self.routes.push"),
    "api: an authorizer without a URI calls nobody": (A, "                self.parts.every_function(&mut any);\n", ""),
    "api: a name by variables elsewhere in a body is no trace": (A, "            for part in loose {\n", "            for part in loose.into_iter().take(0) {\n"),
    "api: a variable of AWS is no value": (B, '        out = out.replace(&format!("${{AWS::{name}}}"), value);\n', "        let _ = (name, value);\n"),
    "api: an authorization in small letters is another one": (B, 'a.eq_ignore_ascii_case("NONE")', 'a == "NONE"'),
    "api: an authorizer in a document without a URI is read": (B, "            out.unread |= calls && uri.is_none();\n", "            let _ = calls;\n"),
    # Names.
    "a name is of any Region": (C, "        && same(asked.region.or(region), own.region)\n", ""),
    "a name is of any account": (C, "        && same(asked.account, own.account);", ";"),
    "a name with an alias names nothing": (C, "    let is_it = (asked.name == own.name", "    let is_it = asked.qualifier.is_none() && (asked.name == own.name"),
    # What is written.
    "the trace is not written": (W, "self.is_unread().then_some(Field::SendersUnread)", "None::<Field>"),
    "a call of the function is a write of it": ("iam_actions.rs", 'row("lambda:InvokeFunction", Write, Calls, Page, Alone)', 'row("lambda:InvokeFunction", Write, Function, Page, Alone)'),
    # Google Cloud (P54d). Who holds the right.
    "run: an invoker calls nothing": (H, "    (INVOKE, Kind::Calls),\n", '    ("nothing", Kind::Calls),\n'),
    "run: whoever changes the policy calls nothing": (H, '    ("run.services.setIamPolicy", Kind::Calls),\n', '    ("nothing", Kind::Calls),\n'),
    "run: whoever opens the ingress calls nothing": (H, '    ("run.services.update", Kind::Calls),\n', '    ("nothing", Kind::Calls),\n'),
    "run: whoever opens the ingress of a function calls nothing": (H, '    ("cloudfunctions.functions.update", Kind::Calls),\n', '    ("nothing", Kind::Calls),\n'),
    "run: the call of the 1st generation is nothing": (H, "    (CALL, Kind::Calls),\n", '    ("nothing", Kind::Calls),\n'),
    "run: whoever changes the policy of a topic publishes nothing": (H, '    ("pubsub.topics.setIamPolicy", Kind::Topic),\n', '    ("nothing", Kind::Topic),\n'),
    "run: a grant that does not say to whom is of nobody": (H, "    for r in p.ids.of_types(&GRANTS) {\n        if !ON_CHANNELS", "    for r in p.ids.of_types(&GRANTS).into_iter().take(0) {\n        if !ON_CHANNELS"),
    "run: a grant that does not say on what is on nothing": (H, "let anywhere = r.attrs.text(names_target(&r.tf_type)).is_none();", "let anywhere = false;"),
    "run: a role that is not read holds nothing": (H, "RoleContent::Unknown(_) => (read_permissions(), true),", "RoleContent::Unknown(_) => (Default::default(), true),"),
    "run: a right to act as an account is none": (H, "all.filter(move |h| !h.assumed && h.member.as_deref() != Some(own.as_str()))", "all.filter(move |h| false && !h.assumed && h.member.as_deref() != Some(own.as_str()))"),
    "run: whoever makes a key does not act as the account": (H, '    "iam.serviceAccountKeys.create",\n', '    "iam.serviceAccountKeys.nothing",\n'),
    "run: whoever sets the policy of the project calls nothing": (H, "    on_channels.chain(ACTING).chain(POLICIES)", "    on_channels.chain(ACTING).chain(POLICIES.into_iter().take(0))"),
    "run: whoever sets the policy of folders sets that of a project right below the organization": (S, "            Some(1) => Kind::FolderPolicy,\n", "            Some(1) => Kind::Policy,\n"),
    "run: whoever sets the policy of folders sets none of a project that may be there": ("iam_gcp.rs", "                // A project that may lie there may lie in a folder. One that the state proves to be right below the\n                // organization does not.\n                for p in self.may_lie_in(scope) {", "                for p in self.may_lie_in(scope).into_iter().take(0) {"),
    "run: whoever sets the policy of an organization sets none of a project that may be there": ("iam_gcp.rs", "                let mut out = vec![self.organization(id)];\n                for p in self.may_lie_in(scope) {", "                let mut out = vec![self.organization(id)];\n                for p in self.may_lie_in(scope).into_iter().take(0) {"),
    "run: whoever sets the policy of the project acts as no account": (S, "        out.extend(self.under(scope, Kind::Account, OPEN_ID_TOKEN));\n", ""),
    "run: whoever makes ID tokens of an account calls nothing": (H, "    out.add_makers_of_tokens();\n", ""),
    "run: whoever makes ID tokens of an account has no deed": ("iam_gcp.rs", "        items.extend(self.by_id_token(g, holder));\n", ""),
    "run: whoever changes a topic publishes nothing": (H, "    (UPDATE_TOPIC, Kind::Topic),\n", '    ("nothing", Kind::Topic),\n'),
    "run: whoever changes a subscription publishes nothing": (H, "    (UPDATE_SUBSCRIPTION, Kind::Topic),\n", '    ("nothing", Kind::Topic),\n'),
    "run: whoever changes a subscription changes each topic of the project": ("iam_gcp.rs", "            Kind::Topic if permission == calls::UPDATE_SUBSCRIPTION => {", '            Kind::Topic if permission == "nothing" => {'),
    "run: an entitlement lets nobody call": (H, "    reading.read_entitlements(&mut out);\n", ""),
    "run: an entitlement that does not say its role is on what its parent covers": (H, "scope.as_ref().filter(|_| role.is_some())", "scope.as_ref()"),
    "run: an organization that may be above gives no entitlement": (H, "            if let Some(scope) = &scope {\n                self.assume_place(scope, &r.address);", "            if let (Some(scope), false) = (&scope, true) {\n                self.assume_place(scope, &r.address);"),
    "run: an organization that may be above gives nothing where nobody is said": (H, "            reading.assume_place(scope, &r.address);\n", "            let _ = scope;\n"),
    "run: a role that does not say what it holds holds nothing": ("iam_gcp.rs", 'if c.attrs.is_null("permissions") ||', 'if false && c.attrs.is_null("permissions") ||'),
    "run: a channel has no policy": ("iam_gcp.rs", "            self.outside.shareable.push(channel);\n", "            let _ = channel;\n"),
    "run: an account of the project is another one": (H, "                .is_some_and(is),\n", "                .is_some_and(|_| false),\n"),
    "run: no older grant is on the service": ("gcp_names.rs", 'SERVICE_V1_GRANTS: &str = "google_cloud_run_service_iam_"', 'SERVICE_V1_GRANTS: &str = "google_cloud_run_service_iam_none_"'),
    # Whom it lets.
    "run: an account that nothing runs as is nobody": (L, "} else if is_own || is_agent(email) {\n", "} else if (is_own || is_agent(email)) && way.traces.len() > 99 {\n"),
    "run: an account of the project that nothing runs as costs a part": (L, "} else if is_own || is_agent(email) {\n", "} else if is_agent(email) {\n"),
    "run: an agent of Google costs a part": (L, "} else if is_own || is_agent(email) {\n", "} else if is_own {\n"),
    "run: an account by which something calls is a trace": (L, "(is_own && self.called_by.contains(email))", "(false && self.called_by.contains(email))"),
    "run: any account by which something calls is known": (L, "(is_own && self.called_by.contains(email))", "self.called_by.contains(email)"),
    "run: an agent is nobody": (L, "            Member::Managed | Member::Unread => {\n                way.traces\n", "            Member::Managed | Member::Unread => {\n                Way::default().traces\n"),
    "run: an account of a domain of Google costs a part": ("iam_gcp.rs", '    if domain.ends_with("gserviceaccount.com") &&', '    if false && domain.ends_with("gserviceaccount.com") &&'),
    "run: the assumed Editor of a default account is an agent": (L, "is_agent(email) && !self.holders.is_own(email),", "is_agent(email),"),
    "run: every account of a project costs a part": (L, 'if name.starts_with("principalSet://cloudresourcemanager.googleapis.com/") {', 'if false && name.starts_with("principalSet://cloudresourcemanager.googleapis.com/") {'),
    "run: a user is nobody": (L, "            Member::Outside => {\n                way.senders.outside.insert(outside());", "            Member::Outside => {\n                let _ = outside();"),
    "run: whoever may act as the account is not seen": (L, "        if !account.others.is_empty() {\n", "        if false && !account.others.is_empty() {\n"),
    "run: a key of an account is not seen": (L, "            for k in self.ids.of_type(KEY) {\n                let of = k.attrs.text(\"service_account_id\");\n                let is", "            for k in self.ids.of_type(KEY).iter().take(0) {\n                let of = k.attrs.text(\"service_account_id\");\n                let is"),
    "run: a key that does not say of whom is of nobody": (L, "if of.is_none_or(is) {", "if of.is_some_and(is) {"),
    "run: what holds the email is not seen": (L, "            others.extend(self.emails.holding(email, is_read));\n", "            let _ = self.emails.holding(email, is_read);\n"),
    # What gets to the service.
    "run: the ingress does not matter": (Q, "way.senders.all = is_open && ingress == Ingress::Open;", "way.senders.all = is_open;"),
    "run: a closed ingress lets nobody in": (Q, "            if is_open && ingress != Ingress::Open {\n", "            if false && is_open && ingress != Ingress::Open {\n"),
    "run: an ingress that is not known lets nobody in": (K, "        _ => Ingress::Open,\n", "        _ if !shows_open(r) => Ingress::Internal,\n        _ => Ingress::Open,\n"),
    "run: a service that asks nobody asks": (K, 'r.attrs.flag("invoker_iam_disabled") == Some(true)', 'r.attrs.flag("invoker_iam_disabled") == Some(true) && false'),
    "run: the proxy on a service calls nothing": (Q, 'if c.of.attrs.flag("iap_enabled") == Some(true) {', 'if false && c.of.attrs.flag("iap_enabled") == Some(true) {'),
    "run: a grant on the function counts for its service": (Q, "                    } else if h.on_function {\n", "                    } else if h.on_function && false {\n"),
    "run: a function is not the service below it": (K, "            true => is_below(ids, names, self.calls),", "            true => Same::No,"),
    # What names it.
    "run: what names a service calls nothing": (E, '                out[i].insert(format!("{} names it", r.address));\n', "                continue;\n"),
    "run: a name in Base64 is not seen": (E, "        out.extend(decoded.map(Cow::Owned));\n", "        let _ = decoded;\n"),
    "run: a document that is not read names nothing": (E, "            } else if s.hidden {\n", "            } else if false && s.hidden {\n"),
    "run: a tag in front of the host is of another service": (K, "    host.split_once(\"---\").map_or(host, |(_, host)| host)", "    host"),
    "run: an address by the number of the project is of nobody": (K, "            return self.is_by_number(ids, service, number, region);", "            let _ = self.is_by_number(ids, service, number, region);\n            return Same::No;"),
    "run: a domain that is not known is of nobody": (K, "            Same::No => Same::Maybe,\n            is => is,", "            Same::No => Same::No,\n            is => is,"),
    "run: a trigger that sends to some domain calls every service": (E, "            Some(uri) => c.has(ids, uri),\n", "            Some(uri) => c.is_at(ids, uri),\n"),
    "run: a data source calls": (E, "r.address.is_made() || r.is_data() ||", "r.address.is_made() ||"),
    "run: one document that is read is not enough": (E, '["openapi_config", "grpc_config"]\n            .iter()\n            .all(', '["openapi_config", "grpc_config"]\n            .iter()\n            .any('),
    "run: a token that goes elsewhere calls nothing": (Q, "            self.trace(&named, what);\n", "            let _ = (named, what);\n"),
    "run: a token that goes to its service is a trace": (Q, "            named.retain(|i| !pushed.contains(i));\n", ""),
    "run: a function in a rewrite is not named": (E, '            out.extend(w.text("function").map(', '            out.extend(w.text("function").filter(|_| false).map('),
    "run: a scheduler that does not say what it calls calls nothing": (E, "        if hides_an_address(r) {\n            found", "        if false && hides_an_address(r) {\n            found"),
    "run: a trigger for a bucket calls nothing": (Q, '                self.trace(&to, format!("{} calls it for its events", t.address));\n', ""),
    "run: an event that is no topic of the state calls nothing": (Q, '                    self.trace(&[i], format!("its event_trigger calls it for {what}"));\n', "                    let _ = what;\n"),
    "run: a push from a topic outside the state calls nothing": (Q, "        if !sure {\n            let what = format!(\n                \"{} pushes to it from", "        if false && !sure {\n            let what = format!(\n                \"{} pushes to it from"),
    "run: a push that is not settled calls nothing": (Q, "        if !settled {\n", "        if false && !settled {\n"),
    "run: a source of the topic fills nothing": (E, '    if t.attrs.is_set("ingestion_data_source_settings")\n', '    if false && t.attrs.is_set("ingestion_data_source_settings")\n'),
    "run: what names a topic fills nothing": (E, "        if texts_of(r).into_iter().any(names) {\n", "        if false && texts_of(r).into_iter().any(names) {\n"),
    "run: a sink that does not say to which topic sends nothing": (E, "        } else if missing {\n", "        } else if false && missing {\n"),
    # Behind a load balancer.
    "run: a load balancer lets anyone in to a private service": (G, "    if opened.peek().is_none() {\n", "    if false && opened.peek().is_none() {\n"),
    "run: a load balancer lets nobody in to an open service": (G, "    if opened.peek().is_none() {\n", "    if true {\n"),
    "run: a load balancer from outside passes an internal ingress": (G, 'ingress != Ingress::Internal || scheme.is_none_or(|s| s.starts_with("INTERNAL"))', "true || scheme.is_none() || ingress == Ingress::Open"),
    "run: the proxy on a load balancer asks nobody": (G, "    if has_iap(backend) {\n        return Some", "    if false && has_iap(backend) {\n        return Some"),
    "run: the proxy on a load balancer calls nothing": (Q, "                    self.trace(&[i], what);\n", "                    let _ = what;\n"),
    "run: a backend beside the services is shut with them": (G, "if mine.is_empty() || !alone {", "if mine.is_empty() || (!alone && false) {"),
    "run: the proxy calls only what is open": (Q, "if groups::lets_in(callees::ingress(self.callees[i].of), scheme) {", "if opens(&self.who.holders, &self.callees[i]) {"),
    "run: the proxy calls past the ingress": (Q, "if groups::lets_in(callees::ingress(self.callees[i].of), scheme) {", "if groups::lets_in(callees::ingress(self.callees[i].of), scheme) || scheme.is_some() {"),
    "run: a group of another platform is of no service": (G, 'if let Some(of) = first(a, "serverless_deployment") {', 'if let Some(of) = first(a, "serverless_deployment").filter(|_| false) {'),
    "run: a mask gives the backend service no member": (G, "(None, _) => (found.clone(), found)", "(None, _) => (Vec::new(), found)"),
    "run: what a mask may reach has no trace": (G, "(None, _) => (found.clone(), found)", "(None, _) => (found, Vec::new())"),
    "run: a named group needs all too": (G, "unnamed: name.is_none(),", "unnamed: true,"),
    "run: one service behind a mask is enough": ("gcp.rs", "needs = members.len() as u32;", "needs = 1;"),
    "run: a group that may be of a service is of none": (Q, '            self.trace(&g.maybe, format!("{} may send to it", g.of.address));\n', ""),
    # What is written.
    # What gcp.py found.
    "run: a right on a project reaches no account that only a grant names": ("iam_gcp.rs", "found.extend(others.map(", "found.extend(others.filter(|l| l.ends_with(DEFAULT_ACCOUNT)).map("),
    "run: a folder is above no project that only a grant names": ("iam_gcp.rs", "[self.unplaced(&above), self.foreign().to_vec()].concat()", "self.unplaced(&above)"),
    "run: an agent of Google lies below a folder": ("iam_gcp.rs", "if is_agent(email) && !email.ends_with(APP_ENGINE) {", "if false && is_agent(email) {"),
    "run: a number is of no project that only a grant names": ("iam_gcp.rs", "                projects.extend_from_slice(self.foreign());\n", ""),
    "run: a project that only a grant names has a default account": ("iam_gcp.rs", "        projects.retain(|p| !foreign.contains(p));\n", "        let _ = foreign;\n"),
    "run: whoever sets the policy of a project that only a grant names acts as nobody": (S, "        projects.extend(foreign.filter(is_set));\n", "        let _ = foreign.filter(is_set).count();\n"),
    "run: the assumed Editor of an agent hides what the state gives it": (Q, "others.any(|o| has_row(o) && !self.who.is_passed_over(o))", "others.any(has_row)"),
    "run: a whole policy names no account that a key is of": ("secrets/google.rs", "    for m in iam_gcp::members_named(ids) {\n", "    for m in iam_gcp::members_named(ids).into_iter().take(0) {\n"),
    "run: an agent of Google has two sets": ("iam_gcp.rs", "filter(|label| !agents.contains(*label))", "filter(|label| agents.len() < 99 || !agents.contains(*label))"),
    "run: the account of App Engine is of no project": ("iam_gcp.rs", 'if who.is_some_and(|w| w.ends_with(APP_ENGINE)) {', 'if false && who.is_some_and(|w| w.ends_with(APP_ENGINE)) {'),
    "run: whoever makes ID tokens in a project reaches no default account": ("iam_gcp.rs", "if makes_tokens || rows()", "if makes_tokens && false || rows()"),
    "run: a key by the short name is of nobody": (L, "                        || last == email.split('@').next()\n", ""),
    "run: a key that does not say of whom is not of the default account": (L, "of.is_none_or(|id| id.ends_with(DEFAULT_ACCOUNT))", "of.is_some_and(|id| id.ends_with(DEFAULT_ACCOUNT))"),
    "run: what runs as the default account does not pull": (Q, "                found.extend(sure.map(|t| t.part));\n", "                let _ = sure.count();\n"),
    "run: a function by its number is known by both addresses": (K, "is_run(h) && by_number(h).is_none()", "is_run(h)"),
    "run: a call of the service is a write of it": (S, "(INVOKE, Deed::Write, Kind::Calls, Page, When(LetsAnybodyIn))", "(INVOKE, Deed::Write, Kind::Function, Page, No)"),
}


# The mistakes that nothing sees, each with why it is none.
UNSEEN = {
    "api: an API that the state does not hold closes a trace":
        "the reading of the integration leaves a trace of its own on each part that it names (take)",
    "api: a body that is not read leaves its permission read":
        "every function, queue and topic has a trace by that body as well (leave_document)",
    "api: a policy that is not read adds nobody":
        "the IAM channel of a REST API is unread anyway, as a stage may run an older deployment; the note alone changes",
    "a user has no person":
        "a user has no trust policy, and one that is not read is a trace as well; the note alone changes",
    "a group is carried without a load balancer":
        "the attachment to a group that no load balancer of the state forwards to is a trace of its own (in_groups)",
}


def sites():
    out = {}
    for name, (path, code, mistake) in MISTAKES.items():
        text = open(os.path.join(M.ROOT, M.TF, path)).read()
        if text.count(code) != 1:
            print(f"mutants.py: {name}: the code is {text.count(code)} times in {path}")
            sites.wrong = True
            continue
        at = text.index(code)
        out[name] = (path, at, at + len(code), mistake)
    if sites.wrong:
        sys.exit(1)
    return out


sites.wrong = False


def seen(site, dst):
    """What sees the mistake; none for the code as it is."""
    M.copy(M.ROOT, dst)
    if site:
        path, start, end, instead = site
        path = os.path.join(dst, M.TF, path)
        text = open(path).read()
        open(path, "w").write(text[:start] + instead + text[end:])
    manifest = ["--release", "--quiet", "--manifest-path", os.path.join(dst, "Cargo.toml")]
    if M.run("cargo", "build", *manifest).returncode:
        return [M.NO_BUILD]
    b = os.path.join(dst, "target", "release", "infracle")
    by = []
    # What a draw of functions of AWS says of a mistake in the reading of Google Cloud is nothing.
    draws = "--tests" not in sys.argv and not (site and site[0].startswith(("pubsub", "iam_gcp", "gcp_names", "secrets/google")))
    if draws and M.run(sys.executable, os.path.join(HERE, "callers.py"), b, "--seeds", "600", "--jobs", "4").returncode:
        by.append("callers.py")
    if draws and M.run(sys.executable, os.path.join(HERE, "senders.py"), b, "--seeds", "800", "--jobs", "4").returncode:
        by.append("senders.py")
    if draws and M.run(sys.executable, os.path.join(HERE, "apis.py"), b, "--seeds", "4000", "--jobs", "4").returncode:
        by.append("apis.py")
    google = not site or site[0].startswith(("pubsub", "iam_gcp", "gcp_names", "secrets/google"))
    if google and "--tests" not in sys.argv:
        draw = [os.path.join(HERE, "gcp.py"), b, "--first", "1", "--seeds", "4000", "--jobs", "4", "--narrow", "shared-host,idle-default"]
        if M.run(sys.executable, *draw).returncode:
            by.append("gcp.py")
    if "--draws" in sys.argv:
        return by
    # Those of the APIs first, as they see most mistakes in the code of the APIs. A mistake in the reading of Google Cloud
    # is asked of its own second reading and its own tests.
    others = ["terraform_calls", "terraform_function_policy", "terraform_qsecure", "terraform_iam", "terraform_senders"]
    of_google = ["terraform_run_calls"], ["terraform_pgsecure", "terraform_iam"]
    for tests in of_google if google and site else (["terraform_api"], ["terraform_run_calls"], others):
        named = [x for t in tests for x in ("--test", t)]
        test = M.run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", *named)
        failed = re.findall(r"^    ([\w:]+)$", test.stdout, re.M)
        if test.returncode and not failed:
            sys.exit(f"mutants.py: the tests did not run\n{test.stderr[-1500:]}")
        if failed:
            return by + failed[:1]
    return by


if __name__ == "__main__":
    M.HERE, M.sites, M.seen, M.UNSEEN = HERE, sites, seen, UNSEEN
    M.ROOT = os.path.join(HERE, "out", "mark-source")
    sys.exit(M.main())
