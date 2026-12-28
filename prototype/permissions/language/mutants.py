"""Does some check see a mistake in the forms of P52a, in `can`, in its `.during`, or in the checks that join the
permissions with the network (docs/permission-questions.md)?

Plants one mistake at a time in a copy of the crates (out/mutant-N, untracked) and asks `load.py --core`,
`oracle.py --forms` over 120 models (for a mistake in `can`, `oracle.py --can` over 400;
for one in `.during`, `during.py` over 300; for one in the join, `joined.py` over 150), and the tests of the forms. Fails when a mistake goes unseen, when the
code it replaces is not there exactly once, or when the code without a mistake is seen.

Run from the repository root:  python3 prototype/permissions/language/mutants.py [--jobs N] [NAME...]
(about twenty minutes, and `calls: *` ten; a name that ends in `*` stands for all that start so)
"""
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
CORE = "crates/infracle-core/src/"
E, M, R, V, C, D = "permissions/each.rs", "permissions/mod.rs", "resolve/permissions.rs", "resolve/variants.rs", "check.rs", "render.rs"
MISTAKES = {
    # name: (file, code, mistake)
    "subject: a created set is one": (E, ".filter(|&s| exists(m, s) && asked(s))", ".filter(|&s| asked(s))"),
    "subject: a component that runs as a created set is none": (E, "runs_as.iter().all(|&s| asked(s))", "runs_as.iter().all(|&s| exists(m, s) && asked(s))"),
    "subject: a component that runs as one created set is none": (E, "runs_as.len() < 2 && runs_as.iter().all(|&s| exists(m, s));", "runs_as.len() < 2;"),
    "subject: an anyone set is none": (E, "m.permission_set(s).created_by.is_empty()", "m.permission_set(s).created_by.is_empty() && !m.permission_set(s).anyone"),
    "subject: `.except` takes out nobody": (E, "glob(pattern, name, true) && !excepted", "glob(pattern, name, true) && (!excepted || true)"),
    "subject: a pattern of `.except` takes out nobody": (E, "SetRef::Pattern(p) => glob(&p.text, name, true),", "SetRef::Pattern(p) => p.text.is_empty(),"),
    "subject: a component is none": (E, "!alone && runs_as", "!alone && runs_as.len() > 99 && runs_as"),
    "subject: a component that runs as one set is one": (E, "!alone && runs_as", "!runs_as.is_empty() && runs_as"),
    "subject: one set of a component is enough": (E, "runs_as.iter().all(|&s| asked(s))", "runs_as.iter().any(|&s| asked(s))"),
    "subject: the components come first": (E, "    sets.append(&mut components);\n    sets\n", "    components.append(&mut sets);\n    components\n"),
    "answers: another place gives the same": (E, "(sets.into_iter().collect(), origin)", "(sets.into_iter().collect(), origin.filter(|_| false))"),
    "answers: another subject gives the same": (E, "let sets = start_sets(self.table.m, holder);", "let sets: Vec<PermissionSetId> = start_sets(self.table.m, holder).into_iter().take(0).collect();"),
    "answers: only what the first check asks": (E, "wanted.entry(check.origin).or_default().extend(atoms);", "wanted.entry(check.origin).or_insert_with(|| atoms.collect());"),
    "answers: a block says that who writes deletes": (E, "(Action::Delete, &reach.delete)", "(Action::Delete, &reach.write)"),
    "goal: what each holds from the start counts": (E, "|s| start.contains(&s)", "|s| start.contains(&s) && false"),
    "goal: `both` is either": (E, "check.goal.aims().all(|aim| {", "check.goal.aims().any(|aim| {"),
    "goal: `both` of one subject is either": (M, "(self.f.and(each), format!", "(self.f.or(each), format!"),
    "goal: a third deed is left out": (R, "more: aims.collect(),", "more: aims.take(0).collect(),"),
    "goal: `.besides` narrows nothing": (E, "&& !besides.contains(s))", "&& (!besides.contains(s) || true))"),
    "goal: `.besides` narrows the first deed alone": (R, "                *besides = sets.clone();\n", "                if !narrowed {\n                    *besides = sets.clone();\n                }\n"),
    "stop: a subject that was stopped reaches nothing": (E, "let answered = self.answers(holder, check.origin)?;", "let Ok(answered) = self.answers(holder, check.origin) else {\n                continue;\n            };"),
    "output: the chain of the last subject": (E, "let Some(&first) = by.first() else {", "let Some(&first) = by.last() else {"),
    "output: a line that two deeds share is printed twice": (M, "if !last.contains(&line) {", "if !last.contains(&line) || true {"),
    "output: who reaches it is not said": (D, "if let Attackers::Each { .. } = check.subject {", "if false {"),
    "who: components are left out": (E, 'for holder in holders(m, "*", &[], false) {', 'for holder in holders(m, "*", &[], false).into_iter().filter(|h| matches!(h, Holder::Set(_))) {'),
    "who: a delete is a write": (E, "let deeds = [Deed::Read, Deed::Write, Deed::Delete].into_iter();", "let deeds = [Deed::Read, Deed::Write, Deed::Write].into_iter();"),
    "smt2: the formulas of the subjects are not written": (M, "report.smt.extend(known.into_smt());", "let _ = known.into_smt();"),
    "warning: a subject that matches nothing": (M, "for p in std::iter::once(pattern).chain(excepted) {", "for p in std::iter::once(pattern).take(0).chain(excepted) {"),
    "warning: an exception that matches nothing": (M, "for p in std::iter::once(pattern).chain(excepted) {", "for p in std::iter::once(pattern).chain(excepted.take(0)) {"),
    "warning: a created set is matched": (E, "        .filter(|&s| exists(m, s))\n        .chain(run)", "        .chain(run)"),
    "warning: a created set that a component runs as is not matched": (E, ".chain(run)", ".chain(run.take(0))"),
    "warning: nobody is left": (M, "holders(model, text, except, check.footholds.is_some()).is_empty()", "false"),
    "warning: a store in a second deed is an orphan": (C, ".flat_map(|c| c.goal.aims())", ".flat_map(|c| c.goal.aims().take(1))"),
    "variant: the names in a `both` are not read": (V, "Arg::Call(q) => names_of(q, out),", "Arg::Call(_) => {}"),
}

A, W, L, T = "permissions/can.rs", "compromise.rs", "model.rs", "resolve/checks.rs"
OBJ = "let obj = Object::Set(PermissionSetId(t as u32));\n        let (own, denied) = self.documents(g, s, Action::Assume, obj);"
MAY = "let (own, denied) = self.documents(g, s, a, obj);"
GOAL = "Target::Component(a, c) => self.done(g, &held, a, c, true),"
READ = "                for &c in &unlocking {\n                    let read ="
CAN = {
    # Decision 4, row by row. The first row holds five steps that `can` does not take.
    "step: a pass is an assume": (A, "        let same = from.account.is_none() || to", """        let (pass, denied_pass) = self.documents(g, s, Action::Pass, obj);
        if pass == self.f.truth() && denied_pass == self.f.falsity() {
            return pass;
        }
        let same = from.account.is_none() || to"""),
    "step: a set that may grant itself does all": (A, MAY, MAY + """
        let (grants, _) = self.documents(g, s, Action::Grant, Object::Set(PermissionSetId(s as u32)));
        let own = self.f.either(own, grants);"""),
    "step: a set that may revoke itself is denied nothing": (A, MAY, MAY + """
        let (revokes, _) = self.documents(g, s, Action::Revoke, Object::Set(PermissionSetId(s as u32)));
        let denied = self.f.both(denied, -revokes);"""),
    "step: who writes a machine is what it runs as": (A, READ, """                for c in (0..m.components.len() as u32).map(ComponentId) {
                    if !m.component(c).runs_as.is_empty() {
                        let write = self.done(g, &held, Action::Write, c, false);
                        for &t in &m.component(c).runs_as {
                            gains[t.index()].0.push(write);
                            gains[t.index()].1.push(write);
                        }
                    }
                }
""" + READ),
    "step: a set that is to be created is assumed": (A, "!to.created_by.is_empty() || (!open", "(!open"),
    "step: who rewrites a policy is let in": (A, MAY, MAY + """
        let (opens, _) = self.documents(g, s, Action::Grant, obj);
        let own = self.f.either(own, opens);"""),
    "policy: detached by who may revoke it": (A, "            let x = m.policy(p);\n            let scope = policy_account(m, p);", """            let x = m.policy(p);
            let mut all = set.allow.iter().chain(set.policies.iter().flat_map(|&p| &m.policy(p).allow));
            if all.any(|st| st.action.covers(Action::Revoke) && st.targets.contains(&Grantee::Policy(p))) {
                continue;
            }
            let scope = policy_account(m, p);"""),
    "deed: to delete the key is to delete the data": (A, GOAL, """Target::Component(a, c) => {
                        let mut any = vec![self.done(g, &held, a, c, true)];
                        for k in m.component(c).encrypted_with.iter().filter(|_| a == Action::Delete) {
                            any.push(self.done(g, &held, a, k.key, true));
                        }
                        self.f.or(any)
                    }"""),
    "deed: to write a source is to write what runs it": (A, GOAL, """Target::Component(a, c) => {
                        let mut any = vec![self.done(g, &held, a, c, true)];
                        for &x in m.component(c).code_from.iter().filter(|_| a == Action::Write) {
                            any.push(self.done(g, &held, a, x, true));
                        }
                        self.f.or(any)
                    }"""),
    "keys: one of several is enough": (A, "            for k in keys {\n                let doubt", "            for k in keys.iter().take(1) {\n                let doubt"),
    "keys: none is asked for": (A, "if a == Action::Read && all[0] != self.f.falsity() {", "if a == Action::Write && all[0] != self.f.falsity() {"),
    "keys: beside a plain key none is asked for": (A, "(true, _) => Some(Doubt::OtherKey(c, k.key)),", "(true, _) => continue,"),
    "keys: a key that may be needed is not": (A, "(false, true) => Some(Doubt::Key(c, k.key)),", "(false, true) => continue,"),
    "route: a login needs none": (A, "false => self.settled(Doubt::Route(c)),", "false => self.f.truth(),"),
    "route: a login that has none is `unmet`": (A, "false => self.settled(Doubt::Route(c)),", "false => self.f.falsity(),"),
    "route: a login that was handed on needs none": (A, "gains[t].1.push(self.f.both(held[s].plain, step));", "gains[t].1.push(self.f.both(held[s].any, step));"),
    "route: from elsewhere": (A, "Position::Elsewhere => false,\n                }\n            };\n            let entered", "Position::Elsewhere => true,\n                }\n            };\n            let entered"),
    "route: a generated database on no network is open": (A, "return stores || !generated(&comp.terraform, comp.marked);", "let _ = stores;\n                return true;"),
    "route: a generated store on no network is closed": (A, "return stores || !generated(&comp.terraform, comp.marked);", "let _ = stores;\n                return !generated(&comp.terraform, comp.marked);"),
    "route: to one network of the target is enough": (W, "on.iter().all(|&d| {", "on.iter().any(|&d| {"),
    "route: an imported firewall proves": (W, ".filter(|&g| model.firewall(g).terraform.is_none())", ".filter(|&g| model.firewall(g).terraform.is_none() || true)"),
    "route: no firewall proves": (W, "if on.is_empty() {\n            return false;", "if written.is_empty() {\n            return true;\n        }\n        if on.is_empty() {\n            return false;"),
    "route: a part of an imported network proves": (W, ".take(model.networks.len())\n", ".take(1)\n"),
    "route: an imported network on the way proves": (W, "networks.into_iter().any(imported) || ", ""),
    "route: an imported hop on the way proves": (W, " || hops.into_iter().any(carried)", ""),
    "route: an imported link on the way proves": (W, "Hop::Link(l) => model.link(l).terraform.is_some(),", "Hop::Link(_) => false,"),
    "route: a NAT shows the sender": (W, "Seen::Nat(nat) => Actor::Component(nat),\n                    };\n                    self.let_in(&written, actor)", "Seen::Nat(_) => Actor::Network(from),\n                    };\n                    self.let_in(&written, actor)"),
    "anyone: not held": (A, "let anyone = self.m.permission_set(s).anyone;", "let anyone = self.m.permission_set(s).anyone;\n            if anyone && !matches!(self.subject, Holder::Set(x) if x == s) {\n                continue;\n            }"),
    # Decision 2 and its corrections: what is not known.
    "doubt: a right that may be missing is there": (A, "let settled = self.settled(doubt);\n        self.f.both(names, settled)", "let _ = doubt;\n        names"),
    "doubt: a right that may be missing is missing": (A, "let settled = self.settled(doubt);\n        self.f.both(names, settled)", "let _ = doubt;\n        self.f.falsity()"),
    "doubt: a deny that may be there is not": (A, "out.push(self.f.both(names, -settled));", "let _ = settled;"),
    "doubt: a deny that may be there is there": (A, "out.push(self.f.both(names, -settled));", "let _ = settled;\n                out.push(names);"),
    "doubt: a guardrail in no state does not count": (A, "read.chain(unread)", "read.chain(unread.take(0))"),
    "doubt: a trust": (A, "=> self.settled(Doubt::Trust(id, me)),", "=> self.f.truth(),"),
    "doubt: a trust of an account": (A, "true => self.settled(Doubt::TrustAccount(id, a)),", "true => self.f.truth(),"),
    "doubt: what a machine runs as": (A, "                    self.settled(Doubt::RunsAs(c, s))", "                    self.f.truth()"),
    "doubt: what a secret unlocks": (A, "all.push(self.settled(Doubt::Unlocks(c, t)));", ""),
    "doubt: a file from before the marks": (A, "false => self.settled(Doubt::Unmarked),", "false => self.f.truth(),"),
    "doubt: a component from before the marks": (A, "let all = components.chain(sets)", "let all = components.take(0).chain(sets)"),
    "doubt: a set without an account acts": (A, "let all = vec![allowed, -denied, self.placed(s)];\n        let l", "let all = vec![allowed, -denied];\n        let l"),
    "doubt: a set without an account denies as far as it is known": (A, "let stops = !unplaced(set);", "let stops = true;"),
    "doubt: a set without an account is assumed": (A, "-denied, self.placed(s), self.placed(t)];", "-denied, self.placed(s)];"),
    "doubt: a set without an account is unlocked": (A, "vec![read, self.placed(t.index()), self.usable(t.index())]", "vec![read, self.usable(t.index())]"),
    "account: a component without one is in none": (A, "asked.extend(self.lost(c));\n        }\n        let asked = self.f.and(asked);\n        let note = \"some", "let _ = c;\n        }\n        asked.extend(self.homes.iter().map(|(_, all)| all[0].1));\n        let asked = self.f.and(asked);\n        let note = \"some"),
    "account: a component without one is not outside the model": (A, "[Home::Nowhere, Home::Outside]\n", "[Home::Nowhere, Home::Nowhere]\n"),
    "account: a set of another needs no owner": (A, "        let sure = !generated(&comp.terraform, comp.marked)", "        let sure = true || !generated(&comp.terraform, comp.marked)"),
    "account: an `override` says that the owner lets it in": (A, "&& !self.m.is_overridden(comp.span, \"account\")", ""),
    "account: an `override const` says that the owner lets it in": (L, "if self.replaced.contains(&span) {", "if self.replaced.contains(&span) && false {"),
    "account: a role that is named needs no owner": (A, "(Object::Component(c), Some(s)) if giver => self.counts(s, c),", "(Object::Component(c), Some(s)) if giver && !matches!(t, Grantee::Role(_)) => self.counts(s, c),"),
    "account: `over` covers a component of no account": (A, "Home::Nowhere | Home::Outside => false,", "Home::Nowhere | Home::Outside => true,"),
    # Decision 3: every place, every target, from one place.
    "place: the first of several": (A, "        self.sites.iter().flat_map(|s| s.goals.clone()).collect()", "        self.sites.iter().take(1).flat_map(|s| s.goals.clone()).collect()"),
    "place: a condition does not tell two apart": (A, "let key = (&place.told, &place.entered, sends, ways);", "let key = (place.told.is_empty(), &place.entered, sends, ways);"),
    "place: a route does not tell two apart": (A, "keys.iter().position(|k| *k == key)", "keys.iter().position(|k: &(&Vec<bool>, &Vec<ComponentId>, Lit, Vec<outage::Way>)| (k.0, k.2) == (key.0, key.2))"),
    "place: `notFrom` is `from`": (A, "Condition::NotFrom(nets) => !within(nets),\n        })\n    }\n\n    /// Whether `obj`", "Condition::NotFrom(nets) => within(nets),\n        })\n    }\n\n    /// Whether `obj`"),
    "target: the first of several": (A, "for target in self.targets.clone() {\n                self.stop.check()?;", "for target in self.targets.clone().into_iter().take(1) {\n                self.stop.check()?;"),
    "target: none is met": (A, "return Ok(CanVerdict::NotDecided);\n        }\n        self.build()?;", "return Ok(CanVerdict::Met);\n        }\n        self.build()?;"),
    # The rules that `cannot` has too.
    "rule: a guardrail's ceiling": (A, "by.push(-inside);", "let _ = inside;"),
    "rule: a guardrail binds by account": (A, "Grantee::Account(a) => set.account.is_some_and(|sa| m.within(sa, *a)),\n                _ => false,\n            })\n        };\n        self.guards", "Grantee::Account(_) => false,\n                _ => false,\n            })\n        };\n        self.guards"),
    "rule: the scope of a pattern": (A, "(Some(x), Some(a)) => m.within(x, a),\n            _ => true,", "(Some(_), Some(_)) => true,\n            _ => true,"),
    "rule: a trust admits `any` of another account": (A, "holder.filter(|_| st.action == Action::Assume)", "holder.filter(|_| true)"),
    "rule: both sides of two accounts": (A, "let abroad = self.f.both(own, some);", "let abroad = self.f.either(own, some);"),
    "rule: a trust needs an allow of its own": (A, "true => self.f.either(by_allow, named),", "true => by_allow,"),
    "rule: a trust that names nobody": (A, "false => self.f.both(own, trusted),", "false => own,"),
    # What is printed.
    "output: a stop is met": (A, "Err(Stopped) => (CanVerdict::Stopped, Vec::new()),", "Err(Stopped) => (CanVerdict::Met, Vec::new()),"),
    "output: every doubt is what it rests on": (A, "if self.suffices(&[settled, &rest].concat(), all, best, given)? {", "if self.suffices(&[settled, &rest].concat(), all, best, given)? && false {"),
    "output: nothing of an attacker": (A, "            missed.push(Missed {", "            #[allow(clippy::no_effect_underscore_binding)]\n            let _unused = (Missed {"),
    "output: a target that is reached is named": (A, "if !self.f.query(asked, &note)? {\n                    from.push(g);", "if !self.f.query(asked, &note)? || true {\n                    from.push(g);"),
    "output: an `unmet` exits with 0": (D, 'CanVerdict::Unmet => ("unmet", 1),', 'CanVerdict::Unmet => ("unmet", 0),'),
    "output: a `not decided` exits with 0": (D, 'CanVerdict::NotDecided => ("not decided", 2),', 'CanVerdict::NotDecided => ("not decided", 0),'),
    "output: no bounds": (D, 'let can = if model.can.is_empty() { "" } else { CAN_BOUNDS };', 'let can = if true { "" } else { CAN_BOUNDS };'),
    "output: the language server shows a `met`": (D, "CanVerdict::Met => Judged::Met,", "CanVerdict::Met => Judged::Unmet,"),
    "smt2: no file": (M, 'report.smt.extend(text.map(|text| (name, text)));\n        report.can', "let _ = (name, text);\n        report.can"),
    # Decision 12: the short form.
    "claim: one account of several is enough": (R, "&& accounts.all(|&a| model.no_unseen_denials(a).is_some())", "&& accounts.any(|&a| model.no_unseen_denials(a).is_some())"),
    "claim: what names no account is settled": (R, "!g.unseen_in.is_empty()\n                && ", "(!g.unseen_in.is_empty() || model.accounts.iter().any(|a| a.no_unseen_denials))\n                && "),
    "claim: a deny of an `override` is settled": (R, "&& !model.is_overridden(g.span, \"deny\")\n                && accounts", "&& accounts"),
    "claim: not of an account below": (L, "let mut above = above.take(self.accounts.len());\n        above.find", "let mut above = above.take(1);\n        above.find"),
    "claim: a verdict does not say so": (A, "lines.extend(self.ask.relies_on()?);", "let _ = self.ask.relies_on()?;"),
    "claim: a verdict names each": (A, "let taken = self.least(all.clone(), &[], &all, &[], &given)?;", "let _ = &given;\n        let taken = all;"),
    "claim: `drift` reports it": ("terraform/drift.rs", "claimed: match g.taken.is_empty() {", "claimed: match g.taken.is_empty() || true {"),
    "claim: the import says it of attachments": ("terraform/iam_aws/marks.rs", "bounds: vec![Grantee::Decl(Identity::Resource(set.clone()))],\n            over: Vec::new(),\n            unseen: Unseen::No,", "bounds: vec![Grantee::Decl(Identity::Resource(set.clone()))],\n            over: Vec::new(),\n            unseen: Unseen::In(vec![Identity::Resource(set.clone())]),"),
    "claim: a policy of no account is of the others": ("terraform/iam_sets.rs", "_ => *self = Unseen::Nowhere,", "(Unseen::Nowhere, x) => *self = x,\n            _ => {}"),
    "claim: no warning": (M, "vacuous.map(warn).chain(claims_of_callers(model)).collect()", "vacuous.map(warn).take(0).chain(claims_of_callers(model)).collect()"),
    # The readers of a check.
    "reader: `drift` does not see that a `can` asks": (L, "            || !self.can.is_empty()\n", ""),
    "reader: a store in a `can` is an orphan": (C, "Access::Do(_, Data::Component(c)) => Some(c),", "Access::Do(_, Data::Component(c)) if false => Some(c),"),
    "reader: a target that matches nothing is no warning": (M, "        if !hit {\n            warn(&p.text, p.span, kind);", "        if !hit && false {\n            warn(&p.text, p.span, kind);"),
}

U, K = "permissions/can/outage.rs", "circuit.rs"
STOPS = "                false => self.ask.f.falsity(),\n"
DURING = {
    # What is down (Decision 5, and docs/permission-questions.md, Implemented (P52d)).
    "during: nothing is": (U, STOPS, "                false => self.ask.f.truth(),\n"),
    "during: what is corrupted serves": (U, "stopped: stopped_events(m, is),", "stopped: is.fails.clone(),"),
    "during: a zone that is down leaves what is in it": (U, "if self.plan.stopped.contains(&b) {", "if self.plan.stopped.contains(&b) && !matches!(b, Basic::Domain(_)) {"),
    "during: what has no event is up": (U, "return self.ask.settled(Doubt::Eventless(b));", "return self.ask.f.truth();"),
    "during: what has no event is down": (U, "return self.ask.settled(Doubt::Eventless(b));", "return self.ask.f.falsity();"),
    "during: a network without an event is not in the circuit": (K, "net.has_event() || self.during.named.contains(&Basic::Network(n))", "net.has_event()"),
    "during: a link without an event is not in the circuit": (K, "link.has_event() || self.during.named.contains(&Basic::Link(l))", "link.has_event()"),
    "during: a part of a role is enough": (K, "reader.at_least(Mode::Core.need(*k, *spare), of)", "reader.at_least(1, of)"),
    "during: a circuit asks for one less": ("permissions/formula.rs", "let k = k.saturating_sub(given);", "let k = k.saturating_sub(given + 1);"),
    # The target.
    "during: a target that is down answers": (U, "let answers = self.settled(Doubt::Answers(c));", "let answers = self.f.truth();"),
    "during: a target that is down is `unmet`": (U, "let answers = self.settled(Doubt::Answers(c));", "let answers = self.f.falsity();"),
    "during: a target that is down is not deleted": (U, "true if a == Action::Delete || up == self.f.truth() => self.f.truth(),", "true if up == self.f.truth() => self.f.truth(),\n            true if a == Action::Delete => up,"),
    "during: a login needs no target that is up": (U, "all.push(match aim && !by_login {", "all.push(match aim {"),
    # The way of a login, and the places.
    "during: a route is up": (U, "let all = path.elements().map(|e| self.up(e)).collect();", "let all = path.elements().map(|e| self.up(e)).take(0).collect();"),
    "during: the first path is the way": (U, "for path in &found.paths {", "for path in found.paths.iter().take(1) {"),
    "during: a route to one network of the target is enough": (U, "true => (self.f.or(up.clone()), self.f.and(up)),", "true => (self.f.or(up.clone()), self.f.or(up)),"),
    "during: each network of the target needs its route": (U, "true => (self.f.or(up.clone()), self.f.and(up)),", "true => (self.f.and(up.clone()), self.f.and(up)),"),
    "during: a route that is cut is in doubt": (U, "        if way.some == falsity {\n            return Some(falsity);\n        }\n", "        if way.some == falsity {\n            return Some(self.settled(Doubt::Route(c)));\n        }\n"),
    "during: a route that the model does not prove is one": (U, "if way.proven && way.all == self.f.truth() {", "if way.all == self.f.truth() {"),
    "during: a place that is down sends": (U, "(Position::Network(n), Some(_)) => self.up(Node::Network(n)),", "(Position::Network(n), Some(_)) if n.index() > 9999 => self.up(Node::Network(n)),"),
    "during: a place that is down fails a check without `.from`": (U, "(Position::Network(n), Some(_)) => self.up(Node::Network(n)),", "(Position::Network(n), _) => self.up(Node::Network(n)),"),
    "during: a place that is down cuts its own routes": (U, ".filter(|_| self.asked_from.is_none())", ".filter(|_| self.asked_from.is_none() && false)"),
    "during: a place stands with all that is down": (U, "o.standing = under.filter(|&b| o.plan.names(b)).collect();", "o.standing = match under.filter(|&b| o.plan.names(b)).count() {\n            0 => Vec::new(),\n            _ => [&o.plan.stopped[..], &o.plan.eventless[..]].concat(),\n        };"),
    # The subject, the secrets, the keys.
    "during: a subject that is down acts": (U, "let up = self.up(Node::Component(c));\n        let nets", "let up = self.f.truth();\n        let nets"),
    "during: a subject that is cut off acts": (U, "let sends = self.f.or(nets);", "let sends = self.f.truth();\n        let _: Vec<Lit> = nets;"),
    "during: a subject needs each of its networks": (U, "let sends = self.f.or(nets);", "let sends = self.f.and(nets);"),
    "during: a secret that is down is read": (A, "self.done(g, &held, Action::Read, c, false);", "self.done(g, &held, Action::Read, c, true);"),
    "during: a key that is down is used": (U, "let (key, own) = (self.up(Node::Component(k.key)), self.decrypts(k.key));", "let (key, own) = (self.f.truth(), self.decrypts(k.key));"),
    "during: a key under one that is down is used": (U, "let (key, own) = (self.up(Node::Component(k.key)), self.decrypts(k.key));", "let (key, own) = (self.up(Node::Component(k.key)), self.f.truth());"),
    "during: a key of the owner may be down": (U, "        for k in keys {\n            let (key, own)", "        for k in keys.iter().filter(|k| k.caller) {\n            let (key, own)"),
    "during: data under one key or another needs both": (U, "if callers == 0 || callers == keys.len() {", "if true || callers == 0 {"),
    "during: data under one key or another needs one": (U, "let other = self.settled(Doubt::OtherKey(c, k.key));", "let _ = k;\n                let other = self.f.truth();"),
    "during: a delete needs the key": (U, "if a != Action::Delete {\n", "if a != Action::Delete || !by_login {\n"),
    # `requires` of a set.
    "during: `requires` is not read": (U, "let all = all.iter().map(|t| self.up(t.node())).collect();", "let all = all.iter().map(|t| self.up(t.node())).take(0).collect();"),
    "during: the first of `requires` is enough": (U, "let all = all.iter().map(|t| self.up(t.node())).collect();", "let all = all.iter().map(|t| self.up(t.node())).take(1).collect();"),
    "during: the subject needs nothing": (A, "let l = self.f.and(vec![l, stands, usable]);", "let _ = usable;\n            let l = self.f.both(l, stands);"),
    "during: a set that is assumed needs nothing": (A, "(t, self.f.both(l, usable))", "let _ = usable;\n                            (t, l)"),
    "during: a set that is unlocked needs nothing": (A, "vec![read, self.placed(t.index()), self.usable(t.index())]", "vec![read, self.placed(t.index())]"),
    "during: a set of the import needs nothing": (U, "None if generated(&m.permission_sets[s].terraform, m.permission_sets[s].marked) => {", "None if m.permission_sets.is_empty() => {"),
    "during: a set without `requires` is in doubt": (U, "None if generated(&m.permission_sets[s].terraform, m.permission_sets[s].marked) => {", "None => {"),
    "during: a part of the import needs what it shows": (U, "generated(&comp.terraform, comp.marked) && !said", "generated(&comp.terraform, comp.marked) && !said && false"),
    "during: what a part of the import shows is all": (U, "let said = comp.requires_nothing ||", "let said = comp.requires_nothing || !comp.requires.is_empty() ||"),
    "during: an `override` does not say what a part needs": (U, "comp.requires_nothing || m.is_overridden(comp.span, \"requires\")", "comp.requires_nothing"),
    "during: an empty `requires` of a part says nothing": (U, "comp.requires_nothing || m.is_overridden(comp.span, \"requires\")", "m.is_overridden(comp.span, \"requires\")"),
    "during: a part of the import that is repaired is whole": (K, "of.push(Edge::hard(self.arena.unseen(c)));", "if at.is_none() {\n                        of.push(Edge::hard(self.arena.unseen(c)));\n                    }"),
    # The language, the warnings and what is printed.
    "during: `soft` of a set is taken": ("resolve/relations.rs", "&& [\"soft\", \"start\"].contains(&p.call.name.name.as_str()) =>", "&& [\"start\"].contains(&p.call.name.name.as_str()) =>"),
    "during: `requires: []` is none": ("resolve/relations.rs", "self.model.permission_sets[p.index()].requires = Some(all);", "self.model.permission_sets[p.index()].requires = Some(all).filter(|all| !all.is_empty());"),
    "during: no warning of a set without `requires`": (U, "    for s in unwritten {", "    for s in unwritten.into_iter().take(0) {"),
    "during: a warning of a set that is not on the way": (U, "let held = |site: &Site| site.held.contains(&s);", "let held = |_: &Site| true;"),
    "during: no warning of a scenario without effect": (U, "if o.read.is_empty() {", "if o.read.is_empty() && false {"),
    "during: a check that rests on an unsaid set is vacuous": (U, "if !unsaid.is_empty() || ask.doubts.iter().any(needs) {", "if ask.doubts.iter().any(needs) {"),
    "during: a check that rests on an unsaid part is vacuous": (U, "if !unsaid.is_empty() || ask.doubts.iter().any(needs) {", "if !unsaid.is_empty() || ask.doubts.iter().any(needs) && false {"),
    "during: a scenario that a `can` reads does nothing": (C, "(elsewhere || !in_can)\n", "(elsewhere || !in_can || true)\n"),
    "during: the way names a set that is not usable": (A, "            if !self.is_usable(s.index()) {\n                continue;\n            }\n", ""),
    "during: the way ends at a set that cannot act": (A, "            && self.is_taken(a, c, by_login, aim)\n", "            && (self.is_taken(a, c, by_login, aim) || true)\n"),
    "during: an `unmet` lays it on all that is down": (U, "if asked(&mut other.f, &open, &rest)? {", "if asked(&mut other.f, &open, &rest)? && false {"),
    "during: an `unmet` does not say what is down": (U, "if !asked(&mut other.f, &open, &down)? {", "if !asked(&mut other.f, &open, &down)? || true {"),
    "during: the printed check has no scenario": (L, ".map(|s| format!(\" during {}\", m.scenario(s).name));", ".map(|s| format!(\" during {}\", m.scenario(s).name))\n            .filter(|_| false);"),
    "during: `drift` compares what a set requires": ("terraform/drift.rs", "&[\"anyone\", \"createdBy\", \"requires\"]", "&[\"anyone\", \"createdBy\"]"),
}

J, N = "permissions/join.rs", "network.rs"
ITSELF = "            if self.wanted.has(a, c) {\n                self.rule(Fact::Does(a, c), &[f], Note::None);"
HANDS = "            // Whatever its kind, it is in the attacker's hands.\n            Holder::Component(c) => Fact::Owned(c),"
REACHED = "goals.iter().all(|g| g.iter().any(|&f| run.on[f as usize]))"
JOIN = {
    # what a takeover is
    "join: a takeover by `write` counts": (J, "                if m.component(c).compromisable {\n                    self.rule(Fact::Owned(c), &[f], Note::None);", "                if m.component(c).compromisable {\n                    self.rule(Fact::Owned(c), &[f, Fact::Hole(c)], Note::None);"),
    "join: who writes the source of its code does nothing to a component": (J, "for x in self.wanted.runs[c.index()].clone() {", "for x in self.wanted.runs[c.index()].clone().into_iter().take(0) {"),
    "join: a set that writes a channel sends nothing": (J, "                if self.attack.is_channel(c) {\n                    let at", "                if self.attack.is_channel(c) && false {\n                    let at"),
    "join: a `pass` starts nothing": (J, "                self.rule(Fact::Started, &[f], note);\n", ""),
    "join: a set beside `senders` alone sends": (W, "    pub(crate) fn may_send(&self, ch: ComponentId, owned: Option<ComponentId>) -> bool {\n", "    pub(crate) fn may_send(&self, ch: ComponentId, owned: Option<ComponentId>) -> bool {\n        if owned.is_some() {\n            return false;\n        }\n"),
    # what it gives
    "join: a component is no position": (J, "        let at = self.at(Position::Owned(c));\n        self.rule(at, &[f], Note::None);\n", ""),
    "join: a component sends from no place": (J, "            true => self.places.all(),\n            false => self.places.from(&comp.attaches),", "            true => self.places.all(),\n            false => Vec::new(),"),
    "join: one on no network sends from no place": (J, "            true => self.places.all(),\n            false => self.places.from(&comp.attaches),", "            true => Vec::new(),\n            false => self.places.from(&comp.attaches),"),
    "join: code on a component does not read it": (J, ITSELF, ITSELF.replace("self.wanted.has(a, c)", "self.wanted.has(a, c) && a != Action::Read")),
    "join: code on a component does not change it": (J, ITSELF, ITSELF.replace("self.wanted.has(a, c)", "self.wanted.has(a, c) && a != Action::Write")),
    "join: code on a component does not delete it": (J, ITSELF, ITSELF.replace("self.wanted.has(a, c)", "self.wanted.has(a, c) && a != Action::Delete")),
    "join: a read gives no login": (J, "for s in &m.component(c).unlocks {", "for s in m.component(c).unlocks.iter().take(0) {"),
    "join: a deleted key takes nothing with it": (J, "for x in self.wanted.keeps[c.index()].clone() {", "for x in self.wanted.keeps[c.index()].clone().into_iter().take(0) {"),
    "join: code on a key does not use it": (J, "                            self.rule(Fact::Does(a, c), &[f, Fact::Owned(key)], note);\n", ""),
    "join: a reader needs no key": (J, "self.rule(Fact::Does(a, c), &[f, used], note);", "let _ = used;\n                            self.rule(Fact::Does(a, c), &[f], note);"),
    "join: a deed needs a connection": (J, "                self.rule(Fact::Does(a, c), &[f], note);\n            }\n            _ => unreachable!(\"no such request is asked\"),", "                self.rule(Fact::Does(a, c), &[f, Fact::Near(c)], note);\n            }\n            _ => unreachable!(\"no such request is asked\"),"),
    # the places
    "join: a network without its parts": (N, "ancestors_or_self(model, n).iter().any(|x| on.contains(x)));", "on.contains(&n));"),
    "join: its own networks alone": (J, "let through = on.iter().flat_map(|n| &self.sent[n.index()]);", "let through = on.iter().take(0).flat_map(|n| &self.sent[n.index()]);"),
    "join: the origin sends from itself alone": (J, "                for (k, place) in self.places.from(&[n]) {", "                for (k, place) in [(self.places.class(Place::Network(n)), Place::Network(n))] {"),
    "join: what goes on from the internet comes from there": (N, " || abroad[at.network.index()]", ""),
    "join: a request needs no place": (J, "            body.extend(class.map(Fact::Place));\n", ""),
    "join: a joined attacker sends from everywhere": (J, "        let mut out: Vec<Fact> = Vec::new();\n        for n in networks {", "        let mut out: Vec<Fact> = self.places.all().iter().map(|x| Fact::Place(x.0)).collect();\n        for n in networks {"),
    "join: without `.from` nobody connects": (J, "None => (0..m.networks.len() as u32).map(NetworkId).collect(),", "None => Vec::new(),"),
    "join: without `.from` nothing comes from elsewhere": (J, "            out.push(Fact::Place(self.places.class(Place::Elsewhere)));\n", ""),
    "join: what is started is on no network": (J, "for n in 0..m.networks.len() as u32 {\n                    let at", "for n in 0..0 {\n                    let at"),
    "join: what is started sends from no place": (J, "                for (k, place) in self.places.all() {\n                    self.rule(Fact::Place(k), &[f], Note::From(place));", "                for (k, place) in self.places.all().into_iter().take(0) {\n                    self.rule(Fact::Place(k), &[f], Note::From(place));"),
    "join: what is started is behind no firewall": (W, "fw.allows_all || fw.allows.iter().any(|s| matches!(s, Source::Firewall(_)))", "fw.allows_all"),
    "join: a relay shows itself alone": (W, "if comp.keeps_source || comp.passthrough {", "if (comp.keeps_source || comp.passthrough) && false {"),
    "join: a nat shows the sender": (N, "(Seen::Sender, Some(c)) => Seen::Nat(c),", "(Seen::Sender, Some(_)) => Seen::Sender,"),
    "join: what came over a peering goes on": (N, "let over_peering = peering(model, &step);", "let over_peering = peering(model, &step) && false;"),
    "join: a nat takes what came over a vpn": (N, 'Some("vpn" | "directconnect")', 'Some("no such type")'),
    "join: a network of the same whole is a hop": (N, "if let Some(Choice::Route(_)) = choose(model, at.network, target) {", "if choose(model, at.network, target).is_some() {"),
    # the permissions, as this closure has them
    "join: a revoked layer still denies": (J, "                let layer = match obj {\n", "                if m.networks.len() < 99 {\n                    return;\n                }\n                let layer = match obj {\n"),
    "join: no layer denies": (J, "let mut body: Vec<Fact> = layers;", "let mut body: Vec<Fact> = layers.into_iter().take(0).collect();"),
    "join: a grant gives nothing": (J, "                self.rule(Fact::Granted(t.0, x as u32), &[f], note);\n", "                let _ = x;\n"),
    "join: a policy that is rewritten lets nobody in": (J, "                self.rule(Fact::Opened(slot as u32), &[f], note);\n", "                let _ = slot;\n"),
    "join: an entry for an account lets every account in": (J, "Grantee::Account(x) => scope.is_some_and(|sa| m.within(sa, *x)),", "Grantee::Account(_) => scope.is_some(),"),
    "join: an entry that names a set is not enough": (J, "                        if named {\n", "                        if named && false {\n"),
    "join: a trust is enough for another account": (J, "(Action::Assume, Object::Set(t)) => requests.assume[t.index()] == Assume::Trusted,", "(Action::Assume, Object::Set(_)) => true,"),
    "join: a grant reaches every account": (J, "let x = self.t.scope_index(m.permission_set(t).account);", "let _ = t;\n                let x = self.t.scope_index(None);"),
    "join: nobody holds what is anyone's": (J, ".filter(|(_, s)| s.anyone);", ".filter(|(_, s)| s.anyone && false);"),
    # the question
    "join: a target is not reached by a connection": (J, "                false => Fact::Near(c),\n            });\n            goal.extend", "                false => Fact::Does(Action::Read, c),\n            });\n            goal.extend"),
    "join: a target is not reached by a message": (J, "                true => r.at(Position::Channel(c)),\n                false => Fact::Near(c),\n            });", "                true | false => Fact::Near(c),\n            });"),
    "join: a target is reached by its data alone when it is read": (J, "goal.extend(Action::DATA.map(|a| Fact::Does(a, c)));", "goal.push(Fact::Does(Action::Read, c));"),
    "join: a subject that is no compute is only near": (J, HANDS, "            Holder::Component(c) if !m.component(c).compromisable => Fact::Near(c),\n" + HANDS),
    "join: a component is as good as its one set": (E, "let more = footholds && !runs_as.is_empty();", "let more = footholds && runs_as.len() > 1;"),
    "join: `both` is either": (J, REACHED, REACHED.replace(".all(|g|", ".any(|g|")),
    "join: each deed of a `both` has holes of its own": (J, "let found = self.rules.search(&asked, most, true, &stop)?;", "let found = self.rules.search(&asked, most * asked.goals.len(), true, &stop)?;"),
    "join: a held set counts": (J, "sets_of(&r.t, aim, |s| from.contains(&s));", "sets_of(&r.t, aim, |s| from.contains(&s) && false);"),
    "join: what a component holds is held from the start": (J, "sets_of(&r.t, aim, |s| from.contains(&s));", "sets_of(&r.t, aim, |s| from.contains(&s) || m.components.iter().any(|c| c.runs_as.contains(&s)));"),
    # what the model does not say
    "join: one on no network is out of reach": (J, "                && (c.compromisable || !c.forwards_to.is_empty() || named.contains(&x))", "                && named.contains(&x)"),
    "join: a target on no network is out of reach": (J, "                && (c.compromisable || !c.forwards_to.is_empty() || named.contains(&x))", "                && (c.compromisable || !c.forwards_to.is_empty())"),
    "join: a store on no network is in doubt": (J, "                && needs_a_network(c)\n", ""),
    "join: what a channel feeds is in doubt": (W, "!self.called.contains(&x) && !self.by_message_alone(x)", "!self.called.contains(&x)"),
    "join: what a channel feeds is safe behind a relay": (W, "            && !self.is_behind(x)\n", ""),
    "join: what a channel feeds is safe behind a firewall": (W, "            && c.guarded_by.is_empty()\n            && c.forwards_to", "            && c.forwards_to"),
    "join: what a channel feeds is safe when it relays": (W, "            && c.forwards_to.is_empty()\n", ""),
    "join: what a channel feeds is safe in an import with an address": (W, "            && c.terraform.is_none()\n", ""),
    "join: what a channel feeds is safe in an import with marks": (W, "            && !c.marked\n", ""),
    "join: a `cannot` whose origin gets nowhere is met": (J, "if most > 0 && !subjects.is_empty() && self.lost(check.origin) {", "if most > 0 && !subjects.is_empty() && self.lost(check.origin) && false {"),
    "join: a `cannot` without a foothold asks where the origin gets": (J, "if most > 0 && !subjects.is_empty() && self.lost(check.origin) {", "if !subjects.is_empty() && self.lost(check.origin) {"),
    "join: a `resistsCompromise` whose origin gets nowhere is met": (J, "if self.lost(Some(check.origin)) {", "if self.lost(Some(check.origin)) && false {"),
    # the search
    "join: one hole fewer": (J, "for size in 1..=most.min(holes.len()) {", "for size in 1..most.min(holes.len()) {"),
    "join: one hole more": (J, "for size in 1..=most.min(holes.len()) {", "for size in 1..=(most + 1).min(holes.len()) {"),
    "join: sets that are not minimal": (J, ".any(|s| s.iter().all(|x| path.chosen.contains(x)))\n", ".any(|s| s.iter().all(|x| path.chosen.contains(x)) && false)\n"),
    "join: a hole is not taken back": (J, "                run.undo(self, before);\n", "                let _ = before;\n"),
    "join: a fact is taken back and its rules are not": (J, "                self.left[u as usize] += 1;\n", "                self.left[u as usize] += 0;\n"),
    # what is printed
    "join: what runs without a hole is not named": (J, "        if !taken.is_empty() {\n", "        if !taken.is_empty() && false {\n"),
    "join: a target that is written is not named": (J, "if m.component(c).compromisable && body.first() != Some(&Fact::Owned(c)) =>", "if m.component(c).compromisable && body.is_empty() =>"),
    "join: the place is not said": (J, "        format!(\" from {}{by}\", place.name(self.r.m))", "        format!(\"{}\", &format!(\"{}{by}\", place.name(self.r.m))[..0])"),
    "join: a line that comes too early": (J, "stack.push((f, true));\n", "stack.insert(0, (f, true));\n"),
    # who else reads the methods
    "join: `drift` leaves out the network of a `cannot`": ("terraform/drift.rs", "let security = model.asks_of_connections();", "let security = !model.compromise.is_empty();"),
    "join: `drift` leaves out the permissions of a `resistsCompromise`": (L, "            || !self.can.is_empty()\n            || self.compromise.iter().any(|c| c.permissions)\n", "            || !self.can.is_empty()\n"),
    "join: `.withFootholds` twice is taken": (R, 'for name in ["from", "except", "besides", WITH_FOOTHOLDS] {', 'for name in ["from", "except", "besides"] {'),
    "join: a fraction of a component is taken": (T, "if !text.contains('.') => text.parse().ok(),", "=> text.parse::<f64>().ok().map(|n| n as u32),"),
    "join: no warning of what a permission leads to": (W, "            for x in self.joined().near() {", "            for x in self.joined().near().into_iter().take(0) {"),
    "join: a warning that a subject never connects": (W, "model.component(x).compromisable || subjects.contains(&x)", "model.component(x).compromisable || subjects.contains(&x) && false"),
    "join: a warning that a component without a set does nothing": (M, "runs_as.is_empty() && check.footholds.is_none()", "runs_as.is_empty()"),
}

# Calls through the provider (docs/callers.md, Implemented (P54a)), in the plain check and in the joined one.
MODEL = "model.rs"
CALLS = {
    # Decision 2
    "calls: a message for a relay goes no further": (W, "        (!comp.forwards_to.is_empty())\n            .then(", "        (!comp.forwards_to.is_empty() && self.channels.is_empty())\n            .then("),
    "calls: a relay that keeps the source shows nobody": (W, "keeps.then_some(Actor::Unsaid)", "(keeps && false).then_some(Actor::Unsaid)"),
    "calls: a relay that passes through shows nobody": (W, "        let keeps = comp.keeps_source || comp.passthrough;\n        (!comp", "        let keeps = comp.keeps_source;\n        (!comp"),
    "calls: what a message brought is let in nowhere": (W, "return rules.any(|fw| fw.allows_all || !fw.allows.is_empty());", "return rules.any(|fw| fw.allows_all);"),
    "calls: what a message brought is let in everywhere": (W, "return rules.any(|fw| fw.allows_all || !fw.allows.is_empty());", "return rules.next().is_some();"),
    "calls: a relay never calls": (W, "Position::Relay(r, _) => self.calls(*r, ch),", "Position::Relay(r, _) => self.calls(*r, ch) && false,"),
    "calls: a relay sends where it is named": (W, "Position::Relay(r, _) => self.calls(*r, ch),", "Position::Relay(r, _) => self.may_send(ch, Some(*r)),"),
    "calls: code on a relay does not call": (W, "named.contains(&x) || self.calls(x, ch)", "named.contains(&x)"),
    "calls: a function that sends on is not run": (J, "if self.attack.is_run(ch) {", "if self.attack.is_run(ch) && false {"),
    "calls: one that sends on is not run in a plain check": (W, "self.is_run(*ch).then_some(", "(self.is_run(*ch) && false).then_some("),
    "calls: without a network nobody sends": (J, "if self.attack.may_send(ch, None) {", "if self.attack.may_send(ch, None) && false {"),
    # Decision 3
    "calls: unread senders are nobody": (W, "c.senders_unread && !c.delivers_to.is_empty() || model", "model"),
    "calls: unread senders are open": (W, "        self.opened.contains(&ch)\n", "        self.opened.contains(&ch)\n            || self.model.component(ch).senders_unread\n"),
    "calls: an unread channel opens nothing in a joined check": (J, "if m.component(c).senders_unread {", "if m.component(c).senders_unread && false {"),
    # Decision 4
    "calls: nobody calls but whom the model names": (W, "|| model.may_have_unseen_callers(x)", ""),
    "calls: a function that is called opens nothing in a joined check": (J, "if m.is_called(c) {", "if m.is_called(c) && false {"),
    "calls: the address says nothing": (MODEL, "if RESOURCES.contains(&address.tf_type()) {", "if RESOURCES.contains(&address.tf_type()) && false {"),
    "calls: a container without an address is not called": (MODEL, 'None if c.ty.as_deref() == Some("container") &&', 'None if c.ty.as_deref() == Some("no container") &&'),
    "calls: a task is called": (MODEL, '!names.contains(&"aws.EcsTask")', '!names.contains(&"no type")'),
    "calls: a function that somebody wrote is called": (MODEL, "if c.terraform.is_none() && !c.marked {", "if c.terraform.is_none() && !c.marked && c.marked {"),
    "calls: the account claims nothing": (MODEL, ".and_then(|a| self.says(a, |a| a.no_unseen_callers))", ".and_then(|a| self.says(a, |a| a.no_unseen_callers && false))"),
    "calls: an account above claims nothing": (MODEL, ".and_then(|a| self.says(a, |a| a.no_unseen_callers))", ".filter(|&a| self.account(a).no_unseen_callers)"),
    "calls: a function takes no claim back": (MODEL, "c.no_unseen_callers.unwrap_or_else(|| {", "c.no_unseen_callers.filter(|&x| x).unwrap_or_else(|| {"),
    "calls: a claim settles unread senders": (W, "c.senders_unread && !c.delivers_to.is_empty() || model", "c.senders_unread && !c.delivers_to.is_empty() && !c.delivers_to.iter().any(|&r| model.flat_members(r).iter().any(|&m| model.is_called(m) && !model.may_have_unseen_callers(m))) || model"),
    "calls: somebody connects to a function on no network": (W, "!self.called.contains(&x) && !self.by_message_alone(x)", "!self.by_message_alone(x)"),
    "calls: a relay calls no function that it forwards to": (W, "        out.extend(self.invoked(p).into_iter().flat_map(|x| self.handed(x)));\n", ""),
    "calls: a target that a relay calls is not reached": (W, "if members.iter().any(|m| invoked.contains(m)) {", "if members.iter().any(|m| invoked.contains(m) && false) {"),
    "calls: a relay calls no function in a joined check": (J, "for x in self.attack.invoked(&p) {", "for x in self.attack.invoked(&p).into_iter().filter(|_| false) {"),
    "calls: code on a relay calls no function that it forwards to": (W, "let (Position::Relay(r, _) | Position::Owned(r)) = p else {", "let Position::Relay(r, _) = p else {"),
    "calls: a relay calls a function that somebody wrote": (W, ".filter(|x| x != r && self.called.contains(x) && !self.is_channel(*x))", ".filter(|x| x != r && !self.is_channel(*x))"),
    "calls: a relay on no network calls nobody": (W, "self.called.contains(&m) && !self.is_behind_the_unknown(m);", "self.called.contains(&m);"),
    # the wide question and its reason
    "calls: an open channel finds the routes of an import": (W, "if sends && !self.model.reads_calls() {", "if sends {"),
    "calls: an open channel finds no route": (W, "if sends && !self.model.reads_calls() {", "if sends && false {"),
    "calls: a function that is claimed is lost": (W, "            && !(members.iter().all(called) && !members.is_empty())\n", ""),
    "calls: a target on no network hides who may call it": (W, "            && !members.iter().any(|&m| model.may_have_unseen_callers(m))\n", ""),
    "calls: a relay that a message gets to is out of reach": (W, "        let loose: HashSet<ComponentId> = lost.map(|(&x, _)| x).collect();", "        let loose: HashSet<ComponentId> = lost.map(|(&x, _)| x).take(0).collect();"),
    "calls: a plain reason names all that is open": (W, "            if wide.way(target, origin, n)?.is_some() {", "            if wide.way(target, origin, n)?.is_some() && false {"),
    "calls: a joined reason names all that is open": (J, "Some(set) => used = rules.explain(&fewer, set).1,", "Some(_) => needed += 1,"),
    "calls: a reason names a part twice": (W, "loose.iter().filter(|c| !opened.contains(c))", "loose.iter().filter(|c| !opened.contains(c) || true)"),
    "calls: one hole more in the wide question": (W, "let Some(way) = wide.way(target, origin, n)? else {", "let Some(way) = wide.way(target, origin, n + 1)? else {"),
    "calls: a set that is not minimal is a candidate no more": (W, "!leads.contains(*c) && (free.hits || !free.near.is_disjoint(&leads))", "!leads.contains(*c) && free.hits"),
    # warnings and readers
    "calls: no warning of a relay that connects to a function": (W, "            .chain(self.connects_to_functions())\n", ""),
    "calls: a relay that is told though it calls": (W, "function(x) && !called.contains(&x)", "function(x)"),
    "calls: a sender that is a relay never sends": (W, "let sends = |&x: &ComponentId| acts(x) || self.calls(x, ch);", "let sends = |&x: &ComponentId| acts(x);"),
    "calls: a claim that settles nothing is not told": (M, ".chain(claims_of_callers(model))", ""),
    "calls: `drift` does not compare unread senders": ("terraform/drift.rs", "if self.unread != state.unread && !settled {", "if self.unread != state.unread && !settled && false {"),
}
JOIN |= CALLS

FAST = {**os.environ, "CARGO_PROFILE_RELEASE_INCREMENTAL": "true", "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=FAST)


def seen(name, file, code, mistake, dst):
    """What sees the mistake."""
    os.makedirs(dst, exist_ok=True)
    # The tests read samples, documents and data beside the crates.
    for d in ("crates", "presets", "docs", "samples", "prototype"):
        shutil.rmtree(os.path.join(dst, d), ignore_errors=True)
        shutil.copytree(os.path.join(ROOT, d), os.path.join(dst, d), ignore=shutil.ignore_patterns("out", "target", "__pycache__"))
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(os.path.join(ROOT, f), dst)
    path = os.path.join(dst, CORE, file)
    text = open(path).read()
    if text.count(code) != 1:
        sys.exit(f"mutants.py: {name}: the code is {text.count(code)} times in {file}")
    open(path, "w").write(text.replace(code, mistake))
    manifest = ["--release", "--quiet", "--manifest-path", os.path.join(dst, "Cargo.toml")]
    build = run("cargo", "build", *manifest)
    if build.returncode:
        sys.exit(f"mutants.py: {name} does not build\n{build.stderr[-2500:]}")
    b, by = os.path.join(dst, "target", "release", "infracle"), []
    core = run(sys.executable, os.path.join(HERE, "load.py"), "--core", "--asked", *([] if name in JOIN else ["--without-join"]), b)
    if "load.py --core:" not in core.stdout:
        sys.exit(f"mutants.py: {name}: load.py did not run\n{core.stderr[-1500:]}")
    by += ["load.py --core"] if core.returncode else []
    if by and name not in MISTAKES:
        return by  # one check that sees it is enough, and there are many
    if name in CALLS:  # the tests take seconds, the models minutes
        test = run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", "--test", "calls")
        failed = re.findall(r"^    ([\w:]+)$", test.stdout, re.M)
        if failed:
            return [failed[0]]
    if name in JOIN:
        models = run(sys.executable, os.path.join(HERE, "joined.py"), b, "150", "77", "--jobs", FAST["CARGO_BUILD_JOBS"])
        if "joined.py: 150 models" not in models.stdout:
            sys.exit(f"mutants.py: {name}: joined.py did not run\n{models.stderr[-1500:]}")
        by += ["joined.py"] if "differences 0" not in models.stdout else []
    elif name in DURING:
        models = run(sys.executable, os.path.join(HERE, "during.py"), b, "300", "77", "--jobs", FAST["CARGO_BUILD_JOBS"])
        if "during.py: 300 models" not in models.stdout:
            sys.exit(f"mutants.py: {name}: during.py did not run\n{models.stderr[-1500:]}")
        by += ["during.py"] if "differences 0" not in models.stdout else []
    else:
        count, form = ("400", "--can") if name in CAN else ("120", "--forms")
        models = run(sys.executable, os.path.join(HERE, "oracle.py"), b, count, "77", form, "--jobs", FAST["CARGO_BUILD_JOBS"])
        if f"oracle.py: {count} models" not in models.stdout and "rejected" not in models.stderr:
            sys.exit(f"mutants.py: {name}: oracle.py did not run\n{models.stderr[-1500:]}")
        # A run this short may leave a rule untried, which is no sight of a mistake.
        by += ["oracle.py"] if "oracle.py: differences 0," not in models.stdout else []
    if by and name not in MISTAKES:
        return by
    can = [("infracle-cli", ["--test", "can", "--test", "lsp_verify", "--test", "terraform_marks", "--", "--skip", "a_new_run", "--skip", "sample"])]
    during = [("infracle-cli", ["--test", "can_during", "--test", "lsp_verify"]), ("infracle-core", ["--lib", "every_field"])]
    joined = [("infracle-cli", ["--test", "joined", "--test", "samples", "--test", "calls"])]
    for package, tests in joined if name in JOIN else during if name in DURING else can if name in CAN else (("infracle-core", ["--lib", "each"]),
                           ("infracle-cli", ["--test", "permission_questions", "--test", "samples", "--test", "lsp_variants", "--", "--skip",
                                             "renaming_every_name_of_the_variants"])):
        test = run("cargo", "test", *manifest, "--no-fail-fast", "-p", package, *tests)
        failed = re.findall(r"^    ([\w:]+)$", test.stdout, re.M)
        if test.returncode and not failed:
            sys.exit(f"mutants.py: {name}: the tests of {package} did not run\n{test.stderr[-1500:]}")
        by += [failed[0]] if failed else []
    return by


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 4
    args = [a for a in args if a != "--jobs"]
    FAST["CARGO_BUILD_JOBS"] = FAST["RUST_TEST_THREADS"] = str(max(1, 8 // jobs))
    free = Queue()
    for n in range(jobs):
        free.put(os.path.join(HERE, "out", f"mutant-{n}"))

    def one(item):
        dst = free.get()
        try:
            return item[0], seen(item[0], *item[1], dst)
        except SystemExit as e:
            return item[0], e
        finally:
            free.put(dst)
    named = lambda k, a: k.startswith(a[:-1]) if a.endswith("*") else k == a
    todo = {k: v for k, v in {**MISTAKES, **CAN, **DURING, **JOIN}.items() if not args or any(named(k, a) for a in args)}
    if not todo or any(not any(named(k, a) for k in todo) for a in args):
        sys.exit("mutants.py: no such mistake")
    # Each family has checks of its own, and none of them may see the code as it is.
    firsts = [(k, *v[:2]) for k, v in (next(iter(f.items())) for f in (MISTAKES, CAN, DURING, JOIN) if f.keys() & todo.keys())]
    for name, file, code in firsts:
        by = seen(name, file, code, code, os.path.join(HERE, "out", "mutant-0"))
        if by:
            sys.exit(f"mutants.py: the code without a mistake is seen by {'; '.join(by)}, as `{name}` would be")
    unseen = 0
    with ThreadPoolExecutor(jobs) as pool:
        for name, by in pool.map(one, todo.items()):
            unseen += not by or isinstance(by, SystemExit)
            print(f"{by}" if isinstance(by, SystemExit) else f"{'seen  ' if by else 'UNSEEN'} {name}: {'; '.join(by)}", flush=True)
    print(f"mutants.py: {len(todo)} mistakes, unseen {unseen}")
    return 1 if unseen else 0


if __name__ == "__main__":
    sys.exit(main())
