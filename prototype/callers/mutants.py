"""Does some check see a mistake in how the import reads who calls a function (docs/callers.md, Implemented (P54b))?

Each of MISTAKES is put into a copy of the crates, one at a time, and asked of callers.py beside this file, and of the tests
of the import. It says which of the two saw it: what callers.py alone does not see, its draw does not reach. Fails when
neither does, and when the code without a mistake is seen by one.

Run from the repository root:  python3 prototype/callers/mutants.py [--jobs N] [--list] [--tests] [PART OF A NAME...]
--tests: the tests alone, which is quicker.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "permissions", "language"))
import import_mutants as M  # noqa: E402  the copies and the builds

C, R, I = "channels/calls.rs", "channels.rs", "iam_aws.rs"
MISTAKES = {
    # What a statement counts for.
    "a call by the URL alone is a direct one": (C, "            via || c.key == ", "            false && via || c.key == "),
    "an authorization type does not matter to a direct call": (C, "via || c.key == \"lambda:functionurlauthtype\"", "via"),
    "a statement counts for a URL of any authorization": (C, '                c.key != "lambda:functionurlauthtype"\n', '                true || c.key != "lambda:functionurlauthtype"\n'),
    "a condition with IfExists asks for its key": (C, '        && !c.operator.ends_with("IfExists")\n', ""),
    "a negated condition asks for its key": (C, '    !c.operator.contains("Not")\n        && ', "    "),
    "a resource of another provider calls nothing": (C, "        } else if !is_inert(&r.tf_type) {", '        } else if r.tf_type.starts_with("aws_") && !is_inert(&r.tf_type) {'),
    "a bare name in a resource of another provider names nothing": (C, "        if let Some((_, key)) = of_one {", "        if let (Some((_, key)), false) = (of_one, true) {"),
    "a topic calls by a URL": (C, "            if c.target == Target::Calls {\n                delivered", "            if true {\n                delivered"),
    # Rights.
    "a grant makes no sender": (C, "let mine = |r: &&Row| r.target == c.target && matches!(r.deed, Deed::Write | Deed::Grant);", "let mine = |r: &&Row| r.target == c.target && matches!(r.deed, Deed::Write);"),
    "a grant of the policy lets nobody call": (C, "                r.target == c.target\n                    && matches!(r.deed, Deed::Write | Deed::Grant)", "                r.target == c.target\n                    && matches!(r.deed, Deed::Write)"),
    "a Deny with a condition denies": (C, "of(Effect::Deny).filter(|st| st.condition.iter().flatten().next().is_none());", "of(Effect::Deny).filter(|_| true);"),
    "a Deny on a part of what is allowed denies all": (C, "Match::covers_every_of(st.resource.as_ref(), &allows, &t, true)", "st.resource.as_ref().is_none_or(|m| m.covers_some(&t, true))"),
    "a right on an alias calls nothing": (C, "    let rest = [function, part].into_iter().filter(|a| *a != own);", "    let rest = [function].into_iter().filter(|a| *a != own);"),
    "whoever starts a machine is nobody": (C, "compute.is_some_and(|c| c.target == Target::StateMachine)", "false && compute.is_some_and(|c| c.target == Target::StateMachine)"),
    "a trust for others is not seen": (C, "            if let Some(who) = others {\n", "            if let (Some(who), false) = (others, true) {\n"),
    "a trust for anybody is not seen": (C, 'return Some("its trust lets anybody take it".to_string());', "continue;"),
    "a trust that is not read is none": (C, 'return Some("its trust is not read".to_string());', "return None;"),
    "a role that nobody takes calls nothing": (C, "} else if by.is_empty() {\n", "} else if false {\n"),
    "a user has no person": (C, "        if r.tf_type == USER {\n", "        if false && r.tf_type == USER {\n"),
    "the policies of groups are not read": (C, '["aws_iam_user_policy", "aws_iam_group_policy"]', '["aws_iam_user_policy"]'),
    "the policies attached to groups are not read": (C, '            ("aws_iam_group_policy_attachment", "policy_arn"),\n', ""),
    "a role of another state has no policy": (C, "            if !of_role(r) {\n", "            if false && !of_role(r) {\n"),
    "a policy that is not read allows nothing": (C, "            _ => vec![iam::allow_everything()],", "            _ => Vec::new(),"),
    # The policy of the function.
    "a service is nobody": (C, "        for who in service {\n", "        for who in service.iter().take(0) {\n"),
    "a service without a source is a trace": (C, "        let mut open = sources.is_empty() && others.is_empty();", "        let mut open = false;"),
    "a source of any account is a trace": (C, "                open = true;\n", '                out.traces.insert(format!("{trace} for any"));\n'),
    "a source account alone says who": (C, "        if sources.is_empty() && !others.is_empty() {\n", "        if false && sources.is_empty() {\n"),
    "a source that the state does not follow is nobody": (C, '                out.traces.insert(format!("{trace} for {source}"));\n', ""),
    "a group is carried without a load balancer": (C, "        self.p.is_forwarded_to(&tg.address) && calling", "        true && calling"),
    "a group is carried without the function": (C, "calling.is_some_and(|all| all.contains(&&tg.address))", "calling.is_some()"),
    "a topic that a permission names is not followed": (C, "                out.topics.push(topic);\n", "                let _ = topic;\n"),
    "another account is nobody": (C, "                out.senders.outside.insert(of);\n", "                let _ = of;\n"),
    "a principal that the state does not hold is nobody": (C, "                    None => {\n                        traces.insert(format!(\"{owner} lets {who} call it\"));\n                    }", "                    None => {}"),
    "a unique id is nobody": (C, "            } else if !is_account(account) {\n                out.traces.insert(format!(\"{owner} lets {who} call it\"));\n", "            } else if !is_account(account) {\n"),
    "a federated principal is nobody": (C, "        for who in federated.iter().chain(canonical) {\n            out.traces", "        for who in federated.iter().chain(canonical).take(0) {\n            out.traces"),
    "anyone in an organization is nobody": (C, "        out.senders.all = true;\n        let keys", "        out.senders.all = st.condition.iter().flatten().next().is_none();\n        let keys"),
    "a permission that does not say of what is of nothing": (C, '                Names::Maybe => "does not say of which function it is",', "                Names::Maybe => continue,"),
    "a permission that does not say what allows nothing": (C, '                Names::Yes if unsaid => "does not say whom it lets do what",\n', ""),
    "a policy that is not read lets nobody in": (C, '                out.insert(p.address.to_string(), "holds a policy that is not read");', ""),
    # URLs.
    "a URL without authorization is closed": (C, "            c.senders.all = true;\n        }\n    }\n\n    /// The resources that hold a part", "        }\n    }\n\n    /// The resources that hold a part"),
    "a URL that does not say how it authorizes asks for it": (C, 'if c.target == Target::Url && auth != Some("AWS_IAM") && !policy.known {', 'if c.target == Target::Url && auth == Some("NONE") && !policy.known {'),
    "a whole policy closes no URL": (C, 'auth != Some("AWS_IAM") && !policy.known {', 'auth != Some("AWS_IAM") {'),
    "a URL that the state does not hold is none": (C, "                self.by_unseen_url(&mut c, &holders, &loose);\n", ""),
    "a URL that does not say of what is of nothing": (C, "                c.traces.extend(self.of_other_urls(function));\n", ""),
    "a URL that may be of another function settles a trace": (C, "function_of(ids, u).is_some_and(|of| of.address == f.address)", "url_names(u, f) == Names::Yes"),
    "an authorization that is not known is another one": (C, '    auth.filter(|a| ["NONE", "AWS_IAM"].contains(a))', "    auth"),
    "a URL that its policy closes settles a trace": (C, " && !policy_of(ids, u).known,", ","),
    "a right to open a URL is none where the state holds none": (C, '        "lambda:UpdateFunctionUrlConfig" => Some((*a, Deed::Grant)),', '        "lambda:UpdateFunctionUrlConfig" => None,'),
    "a right by a URL gives no deed on the calls": (I, "in given.into_iter().filter(|_| !is_anyone)", "in given.into_iter().take(0).filter(|_| !is_anyone)"),
    "a right by a URL stays beside its Deny": (I, "denies.map_or(&[][..], Vec::as_slice)", "denies.map_or(&[][..], |_| &[][..])"),
    "an unread policy of a role allows nothing": (C, "            if own.iter().any(|p| p.unread) {\n", "            if false && own.iter().any(|p| p.unread) {\n"),
    # Traces.
    "a rotation of a secret does not call it": (C, '    "aws_secretsmanager_secret",\n', '    "aws_secretsmanager_",\n'),
    "what names a function does not call it": (R, "    calls::name_it(ids, functions, &mut traces);\n", ""),
    "a dashboard calls it": (C, '    "aws_cloudwatch_dashboard",\n', ""),
    "a destination of a function does not call it": (C, '"aws_lambda_function_event_invoke_config"', '"aws_lambda_function_event_invoke"'),
    "a group that nothing forwards to calls nobody": (C, "        if is_read || !of_functions {\n", "        if is_read || !of_functions || on.is_some() {\n"),
    "a group that may hold the function does not": (C, '                Names::Maybe => format!("{} does not say what it puts in its group", a.address),', "                Names::Maybe => continue,"),
    "a source of events that is no queue is none": (R, "                    of.insert(format!(\n                        \"{} gives it what {} holds\",", "                    drop(format!(\n                        \"{} gives it what {} holds\","),
    "a disabled mapping delivers": (R, 'if m.attrs.flag("enabled") == Some(false) {', "if false {"),
    "a topic of another state sends nothing": (R, '                        of.insert(format!("{} sends to it", s.address));\n', "                        let _ = of;\n"),
    # Names.
    "a name is of any Region": (C, "        && same(asked.region.or(region), own.region)\n", ""),
    "a name is of any account": (C, "        && same(asked.account, own.account);", ";"),
    "a name with an alias names nothing": (C, "    let is_it = (asked.name == own.name", "    let is_it = asked.qualifier.is_none() && (asked.name == own.name"),
    # What is written.
    "the trace is not written": (C, "            fields.push(Field::SendersUnread);\n", ""),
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
    test = M.run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", "--test", "terraform_calls", "--test",
                 "terraform_function_policy", "--test", "terraform_qsecure", "--test", "terraform_iam")
    failed = re.findall(r"^    ([\w:]+)$", test.stdout, re.M)
    if test.returncode and not failed:
        sys.exit(f"mutants.py: the tests did not run\n{test.stderr[-1500:]}")
    return by + failed[:1]


if __name__ == "__main__":
    M.HERE, M.sites, M.seen, M.UNSEEN = HERE, sites, seen, UNSEEN
    M.ROOT = os.path.join(HERE, "out", "mark-source")
    sys.exit(M.main())
