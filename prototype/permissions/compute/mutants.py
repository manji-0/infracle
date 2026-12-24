#!/usr/bin/env python3
"""mutants.py [--jobs N] [--google | --aws] [NAME...]: does some check see a mistake in the rows and the
conditions of P51b and P51c?

Plants one mistake at a time in a copy of the crates (out/mutant-N, untracked): each row of
`iam_actions.rs` on compute that runs as a role is taken out, and each condition of MISTAKES is broken. A
mistake is seen when `hosts.py` fails over 600 states, or `checks.py`, or the tests `terraform_compute_aws`
and `terraform_compute`. The rows of `iam_gcp.rs` on the compute of P51c and the conditions of GOOGLE are
broken the same way, with `groups.py` over 1,500 states and the tests of GOOGLE_TESTS. Fails when a mistake
goes unseen, when the code it replaces is not there exactly once, or when the code without a mistake is seen.

Run from the repository root (about an hour and a half with 5 jobs).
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
CODE = "crates/infracle-core/src/terraform/"
C, I, A, N = "compute_aws.rs", "iam_aws.rs", "iam_actions.rs", "compute_actions.rs"
MISTAKES = {
    # name: (file, code, mistake)
    "exec: the switch is never off": (C, 'flag("enable_execute_command") == Some(false)', 'flag("enable_execute_command") == Some(false) && false'),
    "exec: a null switch is off": (C, 'flag("enable_execute_command") == Some(false)', 'flag("enable_execute_command") != Some(true)'),
    "hosts: no machine of the caller's joins them": (C, "if t.hosts.open {", "if false {"),
    "hosts: a machine joins Fargate too": (C, "if t.hosts.open {", "if true {"),
    "hosts: bare ones are not written": (C, "if t.hosts.bare {", "if false {"),
    "express: every service is one": (C, "if t.of.tf_type == EXPRESS {", "if true {"),
    "template: $Latest is a fixed version": (C, '"$Latest" => Version::Latest,', '"$Latest" => Version::Fixed,'),
    "template: $Default is a fixed version": (C, '"$Default" => Version::Default,', '"$Default" => Version::Fixed,'),
    "template: $Default moves with a new version": (C, '"$Default" => Version::Default,', '"$Default" => Version::Latest,'),
    "template: no version is $Latest": (C, 'spec.text("version").unwrap_or("$Default")', 'spec.text("version").unwrap_or("$Latest")'),
    "template: the state holds every version": (C, "        if !known {\n            return self.launched(", "        if false && !known {\n            return self.launched("),
    "template: a name of any account and Region": (C, '(None, Some(name)) => self.named(TEMPLATE, "name", name, &at),', '(None, Some(name)) => self.named(TEMPLATE, "name", name, &Place::NOWHERE),'),
    "configuration: a name of any account and Region": (C, 'self.named(CONFIGURATION, "name", name, &at)', 'self.named(CONFIGURATION, "name", name, &Place::NOWHERE)'),
    "configuration: a missing one runs as nobody": (C, "                own.add(self.launched(&what, &at));\n            }\n            for c in found", "                let _ = what;\n            }\n            for c in found"),
    "template: a missing one runs as nobody": (C, '                own.add(self.launched(\n', '                let _ = (self.launched(\n'),
    "template: it passes a role EC2 may not take": (C, "if !lets_in(role, EC2) {", "if false {"),
    "template: it passes a role of another account": (C, "for role in self.of_profiles(l.at.account) {", "for role in self.of_profiles(None) {"),
    "group: the capacity goes to zero whatever the least": (C, 'int("min_size").is_none_or(|n| n == 0)', 'int("min_size").is_none_or(|_| true)'),
    "group: the capacity never goes to zero": (C, 'int("min_size").is_none_or(|n| n == 0)', 'int("min_size").is_none_or(|_| false)'),
    "group: the tasks on it give it no role": (C, "extend(roles, &t.own.found);", "extend(roles, &[]);"),
    "group: an instance of the state is one of it": (C, "id.is_some_and(|id| self.known_instances.contains(id))", "id.is_some_and(|id| self.known_instances.contains(id) && false)"),
    "instance: the tasks on it give it no role": (I, "hosted.into_iter().flat_map(|(tasks, _)| tasks)", "hosted.into_iter().flat_map(|(tasks, _)| tasks).take(0)"),
    "instance: one whose profile is elsewhere is no host": (C, 'i.attrs.text("iam_instance_profile").is_some()', "!self.names.roles_run_by(i).is_empty()"),
    "check: a component the import writes is an orphan": ("../check.rs", "crate::terraform::is_compute(&t.address)", "false && crate::terraform::is_compute(&t.address)"),
    "check: one with a figure is no orphan": ("../check.rs", "    all.filter(|(_, c)| plain(&c.figures))", "    all.filter(|_| true)"),
    "note: a role that runs is taken by nobody": ("channels.rs", "let who = if by.is_empty() {", "let who = if true || by.is_empty() {"),
    "names: near is any account": (C, "may_share_account(self.account, other.account)\n            && may_share_account(self.region, other.region)", "may_share_account(self.region, other.region)"),
    "names: near is any Region": (C, "may_share_account(self.account, other.account)\n            && may_share_account(self.region, other.region)", "may_share_account(self.account, other.account)"),
    "names: only what is surely there": (C, "        if there.is_empty() {\n            all\n", "        if there.is_empty() {\n            there\n"),
    "roles: an unknown one is none": (C, "let found = self.trusting(service, account);", "let found: Vec<&'a Resource> = self.trusting(service, account).into_iter().take(0).collect();"),
    "roles: one whose profile is elsewhere is not counted": (C, "for r in self.trusting(EC2, account) {", "for r in self.trusting(EC2, account).into_iter().take(0) {"),
    "service: another revision is the one": (C, "            (family, false)\n", "            (family, true)\n"),
    "service: a definition that only may be the one is folded": (C, "                if held {", "                if true {"),
    "service: the host's role is not its": (C, "Some(g) => extend(&mut roles, &g.own.found),", "Some(_) => {}"),
    "service: the roles of other hosts are not its": (C, "            extend(&mut roles, &t.hosts.roles);\n", ""),
    "service: the tasks beside it give nothing": (C, "if n != i && beside(o) {", "if n != i && beside(o) && false {"),
    "service: tasks of any cluster are beside it": (C, "(o.cluster.is_none() || t.cluster.is_none() || o.cluster == t.cluster)", "true"),
    "service: Fargate has hosts": (C, 'Some("FARGATE") => return Hosts::default(),', 'Some("FARGATE") => return self.untied(at, groups),'),
    "service: no launch type is Fargate": (C, 'match from.text("launch_type") {', 'match from.text("launch_type").or(Some("FARGATE")) {'),
    "service: the default strategy is not read": (C, 'providers = named(one.attrs.blocks("default_capacity_provider_strategy"));', "providers = named(Vec::new()).into_iter().chain(one.attrs.texts(\"x\")).collect();"),
    "service: a task set is not read": (C, "= sets.iter().map(|t| &t.attrs).collect();", "= sets.iter().map(|t| &t.attrs).take(0).collect();"),
    "service: a task set of another cluster is read": (C, "&& on.rsplit('/').next() == Some(cluster)", ""),
    "external: the activation is not read": (C, 'a.attrs.text("iam_role").filter(|_| Place::of(a).near(at))', 'a.attrs.text("iam_role").filter(|_| false)'),
    "external: no activation is no role": (C, "        if untied {\n            extend(&mut roles", "        if untied && false {\n            extend(&mut roles"),
    "external: an activation of another account settles it": (C, "roles.is_empty() || !sure", "roles.is_empty()"),
    "cluster: providers of any Region settle it": (C, "at.region.is_some() && Place::of(r).region == at.region);\n        at.account", "at.region.is_some());\n        at.account"),
    "cluster: only ECS shows an account": (C, "all.filter(|p| p.region.is_some() && p.region == at.region)", "all.filter(|p| p.region.is_some() && p.region == at.region && false)"),
    "provider: a cluster that may be elsewhere is its only one": (C, "if !own {\n                        onto_hosts(", "if clusters.is_empty() {\n                        onto_hosts("),
    "provider: a group without its ARN is its": (C, "        (found, false)\n    }", "        let sure = !found.is_empty();\n        (found, sure)\n    }"),
    "task set: one that may be elsewhere is the service's": (C, "if !sure || s.attrs", "if sets.is_empty() || s.attrs"),
    "batch: an environment that may be elsewhere settles it": (C, "tied |= Place::of(e).same(at);", "tied = true;"),
    "provider: a missing one has no hosts": (C, "        if !self.is_sure(&found, at) {\n            hosts.add(self.untied(at, groups));", "        if false {"),
    "provider: a cluster names a missing one": (C, "if !listed.iter().all(held) {", "if false && !listed.iter().all(held) {"),
    "provider: one that a cluster lists is of any account": (C, "if !listed.iter().all(held) {", 'if listed.iter().any(|p| self.named("aws_ecs_capacity_provider", "name", p, &Place::of(c)).is_empty()) {'),
    "provider: a cluster's strategy is of any account": (C, "if !own {\n                        hosts.add(", "if false && !own {\n                        hosts.add("),
    "names: one that may be there is there": (C, "found.iter().any(|r| Place::of(r).same(at))", "found.iter().any(|r| Place::of(r).near(at))"),
    "profile: one that may be the one is": (C, "if !profiles.iter().any(sure) {", "if false && !profiles.iter().any(sure) {"),
    "provider: managed machines have no role": (C, "extend(&mut hosts.roles, &own.found);", "extend(&mut hosts.roles, &[]);"),
    "untied: no group and no instance is a host": (C, "        Hosts {\n            machines,\n", "        machines.clear();\n        Hosts {\n            machines,\n"),
    "batch: no capability is Fargate": (C, '(on.is_empty() || on.iter().any(|c| *c != "FARGATE"))', '(on.iter().any(|c| *c != "FARGATE"))'),
    "batch: the host's role is not its": (C, "extend(&mut roles, &hosts);", "extend(&mut roles, &hosts[..0]);"),
    "batch: only the whole ARN is submitted": (C, 'for on in [arn.clone(), bare.clone(), format!("{bare}:?*")] {', "for on in [arn.clone()] {"),
    "batch: taskRoleArn is not read": (C, 'key.eq_ignore_ascii_case("taskRoleArn")', 'key.eq_ignore_ascii_case("x")'),
    "batch: a definition that is no JSON runs as nobody": (C, "        if !read {\n            out.add(", "        if !read && false {\n            out.add("),
    "job: a role that is not in the state is any": (C, "        if found.is_empty() {\n            notes.push(format!(\n                \"it runs as {value}", "        if found.is_empty() {\n            return self.trusting(\"codebuild.amazonaws.com\", account).into_iter().fold(Roles::default(), |mut a, r| { a.extend(&[r]); a });\n        }\n        if found.is_empty() {\n            notes.push(format!(\n                \"it runs as {value}"),
    "ARN: an unknown part holds a colon": (C, "aligned(&p.split(':').collect::<Vec<_>>(), &parts)", "some(p, on)"),
    "ARN: the name of a trigger holds no colon": (C, "if open && !(same", "if open && !on.contains(\":trigger/\") && !(same"),
    "ARN: a wildcard stays in its segment": (C, "true => on.len().saturating_sub(rest.len()),", "true => 1.min(on.len()),"),
    "ARN: a stack has none": (C, 'r.arn().or_else(by_id)', "r.arn().or_else(|| by_id().filter(|_| false))"),
    "second action: not asked": (I, "for w in x.ways_of(row).iter().filter(|w| self.names_way(st, &w.on)) {", "for w in x.ways_of(row).iter().filter(|w| self.names_way(st, &w.on)) {\n            return (vec![Vec::new()], notes);\n            #[allow(unreachable_code)]"),
    "second action: on any ARN": (I, ".filter(|s| self.names_way(s, on))", ".filter(|_| !on.is_empty())"),
    "deny: every way is denied by one": (I, "                                ways.iter().all(|w| {", "                                ways.iter().any(|w| {"),
    "deny: of the second action is not read": (I, "|| w.also.as_ref().is_some_and(|(action, on)| {", "|| w.also.as_ref().filter(|_| false).is_some_and(|(action, on)| {"),
    "deny: of some ARNs is of all": (I, "by.covers_every(r.action, &Template(&w.on))", "by.covers_some(r.action, &Template(&w.on))"),
    "pattern: the rows of compute that is not there count": (I, "!matches!(row.reading, RowReading::Way(_))\n            ||", "true ||"),
    "pattern: a template's pass counts": ("iam_aws/resource.rs", "return row.deed != Deed::Pass && self.live(row);", "return self.live(row);"),
    "note: runsAs is compared by drift": ("build.rs", "if !super::is_compute_type(address.tf_type()) {", "if true {"),
    "note: the trust of a role that runs is not modeled": (I, "&& !self.p.compute.runs(&role.address, s)", ""),
    "note: an action that is read is noted": (N, "mine.retain(|r| !self.compute.reads(r));", ""),
    "note: what is outside the state is not": (N, "a.read = a.deed != \"read\" && reading_of(a).is_some();", "a.read = true;"),
    "note: a target group is not named": (C, "if groups.is_empty() || roles.is_empty() {", "if true {"),
}

R, T, G, D = "compute_gcp.rs", "gcp_names.rs", "iam_gcp.rs", "iam_gcp/deny.rs"
GOOGLE_TESTS = ["terraform_compute_gcp", "terraform_gcp_names", "terraform_compute", "terraform_pgsecure"]
GOOGLE = {
    "need: a group asks for actAs": (G, "            _ => Need::Nothing,\n", "            (Deed::Write, Kind::Group) => Need::ActAs,\n            _ => Need::Nothing,\n"),
    "need: a job is updated without actAs": (G, '            (Deed::Write, Kind::Job) if permission == "run.jobs.update" => Need::ActAs,\n', "            _ if permission.is_empty() => Need::ActAs,\n"),
    "need: a job is run with actAs": (G, '(Deed::Write, Kind::Job) if permission == "run.jobs.update" => Need::ActAs,', '(Deed::Write, Kind::Job) if !permission.is_empty() => Need::ActAs,'),
    "need: the machines are written without actAs": (G, "                | Kind::ProjectInstances\n                | Kind::Machines\n                | Kind::ProjectMachines,", "                | Kind::ProjectInstances,"),
    "need: a new template is not asked for": (G, "            (Deed::Pass, Kind::Attached) => Need::Template,\n", ""),
    "need: actAs on some account is not enough": (G, "held.is_some_and(|h| missing.iter().any(|a| h.contains(a)))", "held.is_some_and(|h| missing.iter().all(|a| h.contains(a)))"),
    "need: a template by a grant on one resource": (G, "if !g.scope.is_on_resource() && TEMPLATES", "if TEMPLATES"),
    "need: a template that exists is not enough": (G, "TEMPLATES.iter().any(|p| held", "TEMPLATES.iter().take(1).any(|p| held"),
    "need: nobody asks for actAs of some account": (G, "        if runs.iter().any(nobody) {", "        if false && runs.iter().any(nobody) {"),
    "email: default is an account": (R, '(bare != "default").then_some(bare)', "Some(bare)"),
    "email: the full name is not read": (R, "value.rsplit('/').next().unwrap_or(value);\n    (bare", "value;\n    (bare"),
    "machine: a missing block is nobody": (R, '    if !r.attrs.has("service_account") {\n        return None;', '    if !r.attrs.has("service_account") {\n        return Some(Runs::Nobody);'),
    "machine: no block is the default account": (R, "block.map_or(Runs::Nobody, |b|", "block.map_or(Runs::Default(r), |b|"),
    "email: none is nobody": (R, "email(value).map_or(Runs::Default(of), Runs::As)", "email(value).map_or(if of.is_data() { Runs::Default(of) } else { Runs::Nobody }, Runs::As)"),
    "service: a missing block is nobody": (R, "        None => Runs::Unknown {\n            of: r,\n            nobody: false,\n        },", "        None => Runs::Nobody,"),
    "service: a missing block is the default account": (R, "        None => Runs::Unknown {\n            of: r,\n            nobody: false,\n        },", "        None => Runs::Default(r),"),
    "analysis: a group alone does not start it": (R, "        t => GROUPS.contains(&t),\n", "        _ => false,\n"),
    "analysis: an account that is not given does not start it": (R, "            matches!(of_service(r), Runs::Default(_) | Runs::Unknown { .. })", "            false"),
    "version: none is nobody": (R, "        if versions.is_empty() {", "        if false && versions.is_empty() {"),
    "version: without a template is nobody": (R, '                lacks.push("the template of a version".to_string());\n', ""),
    "version: only the first is read": (R, "        for v in versions {", "        for v in versions.into_iter().take(1) {"),
    "version: a template that may be the one is not read": (R, "                if same == Same::No {", "                if same != Same::Yes {"),
    "version: a template that may be the one is it": (R, "                if same == Same::Yes {", "                if same != Same::No {"),
    "version: a missing template is nobody": (R, "            if !sure {\n                lacks", "            if !sure && false {\n                lacks"),
    "version: a template without the block is nobody": (R, '                    None => lacks.push(format!("the service account of {}", t.address)),', "                    None => {}"),
    "version: some machine of an unknown template has an account": (R, "                of: group,\n                nobody: true,", "                of: group,\n                nobody: false,"),
    "version: the default account is the template's": (R, "                        add(Runs::Default(group));\n", ""),
    "version: the default account is the group's": (R, "                            add(Runs::Default(t));\n", ""),
    "note: an older template": (R, 'if policy != Some("PROACTIVE") {', "if policy.is_none() && false {"),
    "note: the backend service": (R, "        if serves.is_empty() {", "        if true || serves.is_empty() {"),
    "note: a template that is read is not modeled": (R, "        self.folded.contains(address)", "        self.folded.contains(address) && false"),
    "note: what is no sender yet": ("pubsub.rs", "let who = match by.is_empty() {", "let who = match true || by.is_empty() {"),
    "note: the condition of the agent": (G, "where the project was created before April 2026", "where the project was created"),
    "note: the state shows no Compute Engine": (G, "if x.sure && !self.shows_machines(p) {", "if false && !self.shows_machines(p) {"),
    "component: Composer is not compromisable": (R, 'COMPOSER => ("workflow", true)', 'COMPOSER => ("workflow", false)'),
    "component: the zone gives no region": (R, "(letter.len() == 1).then_some(region)", "(letter.len() == 0).then_some(region)"),
    "component: the full name gives no region": (R, 'find("regions").or_else(', 'find("x").or_else('),
    "template: the unique id is not read": (T, "        (Some(a), Some(b)) if a == b => return Same::Yes,\n", ""),
    "template: another unique id is the one": (T, "        (Some(_), Some(_)) => return Same::No,", "        (Some(_), Some(_)) => Same::Yes,"),
    "template: an unknown unique id is the one": (T, "        (Some(_), None) => Same::Maybe,", "        (Some(_), None) => Same::Yes,"),
    "template: a number is a name": (T, "Some(n) if is_number(n) => (None, Some(n)),", 'Some(n) if n == "x" => (None, Some(n)),'),
    "template: the unique link is not read": (T, "Some(link.split_once(\"?uniqueId=\")?.1)", "Some(link.split_once(\"?x=\")?.1)"),
    "template: a regional one is a global one": (T, "    if (region.is_some() && !regional) || (global && regional) {", "    if region.is_some() && !regional {"),
    "template: a global one is a regional one": (T, "    if (region.is_some() && !regional) || (global && regional) {", "    if global && regional {"),
    "template: a bare name is of either kind": (T, "    let kind = match region.is_some() || global {", "    let kind = match true {"),
    "template: of any region": (T, "        parts.insert(0, region);", "        parts.insert(0, None);"),
    "template: of any project": (T, '    let projects = match after("projects") {\n        Some(p) => vec![p],', '    let projects = match after("projects") {\n        Some(_) => vec![],'),
    "template: a short name is of any project": (T, "        None => projects_written(group),", "        None => Vec::new(),"),
    "project: the first name settles it": (T, "    found.all(|p| p == one).then_some(one)", "    found.all(|p| p == one || true).then_some(one)"),
    "project: only the attribute gives it": (T, 'let all = [own, in_name("id"), in_name("self_link")];', "let all = [own, None, None];\n    let _ = in_name;"),
    "project: an unknown one is none": (G, "        let Some(own) = &self.projects else {\n            return true;", "        let Some(own) = &self.projects else {\n            return false;"),
    "project: an unknown number is of none": (G, "        for p in written {\n            projects.extend(projects_named(self.ids, p).0);", "        for p in written.into_iter().take(0) {\n            projects.extend(projects_named(self.ids, p).0);"),
    "accounts: one that only a grant names is nobody's": (G, "if open || label.ends_with(DEFAULT_ACCOUNT) {", "if label.ends_with(DEFAULT_ACCOUNT) {"),
    "note: Decision 12 on a group that runs as nobody": (R, "                out.about_group(ids, r, &runs);\n", "                if runs.iter().any(|x| *x != Runs::Nobody) {\n                    out.about_group(ids, r, &runs);\n                }\n"),
    "accounts: open is for a group alone": (G, "                || runs.iter().any(|x| matches!(x, Runs::Unknown { .. }))\n", ""),
    "accounts: a right on them does not reach the default one": (G, "        let reached = self.accounts_reached(grants);", "        let reached = self.accounts_reached(&grants[..0]);"),
    "accounts: a grant that names one does not write it": (G, "                                || named.contains(&label)\n", ""),
    "accounts: every one is written": (G, "                            let written = !of_p51\n", "                            let written = true || !of_p51\n"),
    "accounts: an unknown one is no default one": (G, "                out.extend(self.accounts_of(&Runs::Default(of)));\n", ""),
    "accounts: an unknown one is the default one alone": (G, "self.accounts_in(|x| homes.may_be_of(x));", "self.accounts_in(|x| homes.may_be_of(x) && false);"),
    "accounts: a number names another default one": (G, "                    out.extend(others.map(credential));\n", "                    let _ = others.map(credential);\n"),
    "accounts: those outside the state are not of a project": (G, "        let outside = self.runtime.iter().filter(|x| is(&x.projects));", "        let outside = self.runtime.iter().filter(|x| is(&x.projects) && false);"),
    "attached: where there is no group": (G, "                    !self.compute_under(Kind::Group, one).is_empty()", "                    !self.compute_under(Kind::Group, one).is_empty() || true"),
    "editor: the default account has none": (G, "        for x in self.runtime.clone().iter().filter(|x| x.is_default()) {", "        for x in self.runtime.clone().iter().filter(|x| x.is_default() && false) {"),
    "editor: a binding takes nothing away": (G, "                if self.editor_removed(p, &x.label) {", "                if false && self.editor_removed(p, &x.label) {"),
    "editor: a binding with a condition takes it away": (G, "on(r) && !conditioned && r.attrs.text(\"role\") == Some(EDITOR)", "on(r) && (!conditioned || true) && r.attrs.text(\"role\") == Some(EDITOR)"),
    "editor: a binding that may be another project's takes it away": (G, "named.is_some_and(|(ps, note)| note.is_none() && ps == [project])", "named.is_some_and(|(ps, _)| ps.iter().any(|p| p == project))"),
    "editor: a binding without members takes it away": (G, 'bindings.any(|r| r.attrs.has("members") && ', "bindings.any(|r| "),
    "editor: a policy takes nothing away": (G, "                !editors.any(|(_, members, _)| members.iter().any(|m| is_it(m)))", "                false && !editors.any(|(_, members, _)| members.iter().any(|m| is_it(m)))"),
    "editor: a member by a number is another account": (G, "                    && m.ends_with(DEFAULT_ACCOUNT)\n                    && self", "                    && m.is_empty()\n                    && self"),
    "grant: a job that may be of the project is not": (G, "self.homes(r).may_be_of(projects)))\n            .map(|(a, _, _)|", "self.homes(r).sure && self.homes(r).may_be_of(projects)))\n            .map(|(a, _, _)|"),
    "deny: one that may be of the project is closed": (G, "                    homes.sure && homes.may_be_of(projects)", "                    homes.may_be_of(projects)"),
    "deny: an account that may be of the project is closed": (G, "x.is_none_or(|x| x.sure && x.written && x.may_be_of(projects))", "x.is_none_or(|x| x.written && x.may_be_of(projects))"),
    "deny: it binds who may be of the project": (D, "if (sure || exception) && own", "if (sure || exception || true) && own"),
    "deny: it excepts only who surely is": (D, "if (sure || exception) && own", "if sure && own"),
    "deny: it excepts no account by its number": (D, "if exception && email.ends_with(DEFAULT_ACCOUNT) {", "if false && exception && email.ends_with(DEFAULT_ACCOUNT) {"),
    "deny: it binds no account without a number": (D, "        out.extend(self.unnumbered(&projects));\n", ""),
}
ROW = re.compile(r'^ +\(\s*"([^"]+)",\s*Deed::(\w+),\s*Kind::(\w+),\s*(?:true|false),?\s*(?:Source::\w+,\s*)?\),\n', re.M)
OF_P51C = ("Group", "Machines", "ProjectMachines", "Attached", "Job", "Composer")


def mutants(google=None):
    """Each mistake by its name, those of Google Cloud alone, or those of AWS."""
    aws = {k: (*x, False) for k, x in MISTAKES.items()}
    ours = {f"Google: {k}": (*x, True) for k, x in GOOGLE.items()}
    text = open(os.path.join(ROOT, CODE, G)).read()
    for m in ROW.finditer(text):
        if m[3] in OF_P51C or m[1] == "run.services.setIamPolicy":
            # The array of the rows has a length.
            ours[f"Google row: {m[1]} {m[2]} {m[3]}"] = (G, m[0], m[0].replace(m[1], "x.y.z"), True)
    text = open(os.path.join(ROOT, CODE, A)).read()
    for m in re.finditer(r'^    way\(\s*"([^"]+)",\s*(\w+),\s*(\w+),.*?\),\n', text, re.M | re.S):
        aws[f"row: {m[1]} {m[2]} {m[3]}"] = (A, m[0], "", False)
    rows = sum(k.startswith("Google row") for k in ours)
    if rows != 17:
        sys.exit(f"mutants.py: {rows} rows of P51c in {G}, not 17")
    return {None: {**aws, **ours}, True: ours, False: aws}[google]


# A mistake is built for one short run.
FAST = {**os.environ, "CARGO_PROFILE_RELEASE_INCREMENTAL": "true", "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}


def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=FAST, **kw)


def seen(name, file, code, mistake, google, dst):
    """What sees the mistake, or None."""
    os.makedirs(dst, exist_ok=True)
    # The scripts too: each writes beside itself, and two runs would write over each other.
    for d in ("crates", "presets", "prototype", "docs", "samples"):
        shutil.rmtree(os.path.join(dst, d), ignore_errors=True)
        shutil.copytree(os.path.join(ROOT, d), os.path.join(dst, d), ignore=shutil.ignore_patterns("out", "target", "__pycache__"))
    here = os.path.join(dst, os.path.relpath(HERE, ROOT))
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(os.path.join(ROOT, f), dst)
    path = os.path.join(dst, CODE, file)
    text = open(path).read()
    if text.count(code) != 1:
        sys.exit(f"mutants.py: {name}: the code is {text.count(code)} times in {file}")
    open(path, "w").write(text.replace(code, mistake))
    manifest = ["--release", "--quiet", "--manifest-path", os.path.join(dst, "Cargo.toml")]
    build = run("cargo", "build", *manifest)
    if build.returncode:
        sys.exit(f"mutants.py: {name} does not build\n{build.stderr[-2500:]}")
    b, by = os.path.join(dst, "target", "release", "infracle"), []
    script = ("groups.py", "1500") if google else ("hosts.py", "600")
    states = run(sys.executable, os.path.join(here, script[0]), b, script[1], "77")
    if f" {script[1]} states (" not in states.stdout:
        sys.exit(f"mutants.py: {name}: {script[0]} did not run\n{states.stdout[-500:]}{states.stderr[-1500:]}")
    if states.returncode:
        lines = states.stdout.splitlines()
        by.append(script[0] + " (" + ("a wrong met" if any("false met" in x for x in lines) else "too wide or too narrow") + ")")
    if not by and run(sys.executable, os.path.join(here, "checks.py"), b).returncode:
        by.append("checks.py")
    if not by:
        tests = [x for t in (GOOGLE_TESTS if google else ["terraform_compute_aws", "terraform_compute"]) for x in ("--test", t)]
        test = run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", *tests)
        failed = re.findall(r"^test (\w+) \.\.\. FAILED|^    (\w+)$", test.stdout, re.M)
        if test.returncode:
            by.append("the CLI tests: " + ", ".join(sorted({a or b for a, b in failed})[:2]))
    return by


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 4
    # Eight at once in all: each job builds and runs its states with its share.
    FAST["THREADS"] = FAST["CARGO_BUILD_JOBS"] = FAST["RUST_TEST_THREADS"] = str(max(1, 8 // jobs))
    google = {"--google": True, "--aws": False}.get(next((a for a in args if a in ("--google", "--aws")), None))
    args = [a for a in args if a not in ("--jobs", "--google", "--aws")]
    free = Queue()
    for n in range(jobs):
        free.put(os.path.join(HERE, "out", f"mutant-{n}"))

    def one(item):
        name, (file, code, mistake, of_google) = item
        dst = free.get()
        try:
            return name, seen(name, file, code, mistake, of_google, dst)
        except SystemExit as e:
            return name, e
        finally:
            free.put(dst)

    todo = [m for m in mutants(google).items() if not args or m[0] in args]
    if not todo or {*args} - {m[0] for m in todo}:
        sys.exit("mutants.py: no such mistake")
    # Where the code fails its checks without a mistake, each mistake would look as if it was seen.
    for of_google in {m[1][3] for m in todo}:
        code = mutants(of_google)[next(m[0] for m in todo if m[1][3] == of_google)]
        by = seen("no mistake", code[0], code[1], code[1], of_google, os.path.join(HERE, "out", "mutant-0"))
        if by:
            sys.exit(f"mutants.py: the code without a mistake is seen by {'; '.join(by)}")
    unseen = 0
    with ThreadPoolExecutor(jobs) as pool:
        for name, by in pool.map(one, todo):
            unseen += not by or isinstance(by, SystemExit)
            print(f"{by}" if isinstance(by, SystemExit) else f"{'seen  ' if by else 'UNSEEN'} {name}: {'; '.join(by)}", flush=True)
    print(f"mutants.py: {len(todo)} mistakes, unseen {unseen}")
    return 1 if unseen else 0


if __name__ == "__main__":
    sys.exit(main())
