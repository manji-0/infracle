"""Does some check see a mistake in how the import reads who calls a function (docs/callers.md, Implemented (P54b))?

Each of MISTAKES is put into a copy of the crates, one at a time, and asked of callers.py and senders.py beside this file,
and of the tests of the import. It says which of them saw it: what the tests alone see, no draw reaches. Fails when none
does, and when the code without a mistake is seen by one.

Run from the repository root:  python3 prototype/callers/mutants.py [--jobs N] [--list] [--tests] [PART OF A NAME...]
--tests: the tests alone, which is quicker.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "permissions", "language"))
import import_mutants as M  # noqa: E402  the copies and the builds

C, W, R, I = "channels/calls.rs", "channels/who.rs", "channels.rs", "iam_aws.rs"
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
    "what names a function does not call it": (R, "    calls::name_it(ids, functions, &resources, &mut traces);\n", "    let _ = &resources;\n"),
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
    "a queue is not named by its URL": (C, 'let url = f.attrs.text("url").filter(|u| !u.is_empty());', "let url = None::<&str>;"),
    "a policy of no queue is of none": (R, "stray.next().is_some()", "(false && stray.next().is_some())"),
    "a redrive to no queue goes nowhere": (R, "        let Some(named) = named else {\n            for c in channels.iter().filter(|c| c.kind == Kind::Queue) {", "        let Some(named) = named else {\n            for c in channels.iter().filter(|_| false) {"),
    "a subscription without a protocol does not reach a queue": (R, 'matches!(protocol, "sqs" | "lambda" | "")', 'matches!(protocol, "sqs" | "lambda")'),
    # Names.
    "a name is of any Region": (C, "        && same(asked.region.or(region), own.region)\n", ""),
    "a name is of any account": (C, "        && same(asked.account, own.account);", ";"),
    "a name with an alias names nothing": (C, "    let is_it = (asked.name == own.name", "    let is_it = asked.qualifier.is_none() && (asked.name == own.name"),
    # What is written.
    "the trace is not written": (W, "self.is_unread().then_some(Field::SendersUnread)", "None::<Field>"),
    "a call of the function is a write of it": ("iam_actions.rs", 'row("lambda:InvokeFunction", Write, Calls, Page, Alone)', 'row("lambda:InvokeFunction", Write, Function, Page, Alone)'),
}


# The mistakes that nothing sees, each with why it is none.
UNSEEN = {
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
    if "--tests" not in sys.argv and M.run(sys.executable, os.path.join(HERE, "callers.py"), b, "--seeds", "600", "--jobs", "4").returncode:
        by.append("callers.py")
    if "--tests" not in sys.argv and M.run(sys.executable, os.path.join(HERE, "senders.py"), b, "--seeds", "800", "--jobs", "4").returncode:
        by.append("senders.py")
    test = M.run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", "--test", "terraform_calls", "--test",
                 "terraform_function_policy", "--test", "terraform_qsecure", "--test", "terraform_iam", "--test", "terraform_senders")
    failed = re.findall(r"^    ([\w:]+)$", test.stdout, re.M)
    if test.returncode and not failed:
        sys.exit(f"mutants.py: the tests did not run\n{test.stderr[-1500:]}")
    return by + failed[:1]


if __name__ == "__main__":
    M.HERE, M.sites, M.seen, M.UNSEEN = HERE, sites, seen, UNSEEN
    M.ROOT = os.path.join(HERE, "out", "mark-source")
    sys.exit(M.main())
