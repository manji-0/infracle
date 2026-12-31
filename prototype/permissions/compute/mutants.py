#!/usr/bin/env python3
"""mutants.py [--jobs N] [--aws] [--eks] [--google] [--gke] [--given] [--canary] [--net] [--field] [--code] [NAME...]: does some check see a mistake in the rows and the
conditions of P51b to P51h?

Plants one mistake at a time in a copy of the crates (out/mutant-N, untracked): each row of
`iam_actions.rs` on compute that runs as a role is taken out, and each condition of MISTAKES is broken. A
mistake is seen when `hosts.py` fails over 1,500 states, or `checks.py`, or the tests `terraform_compute_aws`
and `terraform_compute`. The rows of `iam_gcp.rs` on the compute of P51c and the conditions of GOOGLE are
broken the same way, with `groups.py` over 1,500 states and the tests of GOOGLE_TESTS, and those of EKS
with `eks.py` over 1,500 states and the tests `terraform_eks`, and those of GKE with `gke.py` over 1,500 states
and the tests `terraform_gke`. The rows that read what compute is given and the conditions of GIVEN are broken with
`given.py` over 4,500 states and the tests `terraform_given`, and what CANARY writes has to be found by
`canary.py`. The conditions of NET, on the networks, the guards and the senders of the compute and on what
`drift` compares of them, are broken with `net.py` over 3,000 states and the tests of its family. Those of
FIELD, on what the solver makes of `codeFrom`, are broken with `oracle.py` over 300 models. Those of CODE_OF, on where
the compute takes its code from and what replaces it, and the rows on repositories of images are broken with
`code_from.py` over 6,000 states and the tests of its family. Fails when a mistake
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
    "express: every service is one": (C, "        if t.of.tf_type == EXPRESS {\n            for action in", "        if true {\n            for action in"),
    "template: $Latest is a fixed version": (C, '"$Latest" => Version::Latest,', '"$Latest" => Version::Fixed,'),
    "template: $Default is a fixed version": (C, '"$Default" => Version::Default,', '"$Default" => Version::Fixed,'),
    "template: $Default moves with a new version": (C, '"$Default" => Version::Default,', '"$Default" => Version::Latest,'),
    "template: no version is $Latest": (C, 'spec.text("version").unwrap_or("$Default")', 'spec.text("version").unwrap_or("$Latest")'),
    "template: the state holds every version": (C, "        if let Err(lack) = template_held(t, asked) {\n            return self.launched(", "        if let (Err(lack), false) = (template_held(t, asked), true) {\n            return self.launched("),
    "template: a name of any account and Region": (C, '(None, Some(name)) => self.named(TEMPLATE, "name", name, &at),', '(None, Some(name)) => self.named(TEMPLATE, "name", name, &Place::NOWHERE),'),
    "configuration: a name of any account and Region": (C, 'self.named(CONFIGURATION, "name", name, &at)', 'self.named(CONFIGURATION, "name", name, &Place::NOWHERE)'),
    "configuration: a missing one runs as nobody": (C, "                own.add(self.launched(&what, &at));\n", ""),
    "template: a missing one runs as nobody": (C, '                own.add(self.launched(&lack, &at));\n', ''),
    "template: it passes a role EC2 may not take": (C, "if !lets_in(role, EC2) {", "if false {"),
    "template: it passes a role of another account": (C, "for role in self.of_profiles(l.at.account) {", "for role in self.of_profiles(None) {"),
    "group: the capacity goes to zero whatever the least": (C, 'least.is_none_or(|n| n == 0)', 'least.is_none_or(|_| true)'),
    "group: the capacity never goes to zero": (C, 'least.is_none_or(|n| n == 0)', 'least.is_none_or(|_| false)'),
    "group: the tasks on it give it no role": (C, "extend(roles, &t.own.found);", "extend(roles, &[]);"),
    "group: an instance of the state is one of it": (C, "id.is_some_and(|id| self.known_instances.contains(id))", "id.is_some_and(|id| self.known_instances.contains(id) && false)"),
    "instance: the tasks on it give it no role": (I, "hosted.into_iter().flat_map(|(tasks, _)| tasks)", "hosted.into_iter().flat_map(|(tasks, _)| tasks).take(0)"),
    "instance: one whose profile is elsewhere is no host": (C, 'i.attrs.text("iam_instance_profile").is_some()', "!self.names.roles_run_by(i).is_empty()"),
    "check: a component the import writes is an orphan": ("../check.rs", "crate::terraform::is_compute(&t.address)", "false && crate::terraform::is_compute(&t.address)"),
    "check: one with a figure is no orphan": ("../check.rs", "    all.filter(|(_, c)| plain(&c.figures))", "    all.filter(|_| true)"),
    "note: a role that runs is taken by nobody": ("channels.rs", ".filter(|r| !taken(r)).collect();", ".filter(|r| !taken(r) || true).collect();"),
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
    "batch: an environment that may be elsewhere settles it": (C, "hosts.tied |= place.same(at);", "hosts.tied = true;"),
    "provider: a missing one has no hosts": (C, "        if !self.is_sure(&found, at) {\n            hosts.add(self.untied(at, groups));", "        if false {"),
    "provider: a cluster names a missing one": (C, "if !listed.iter().all(held) {", "if false && !listed.iter().all(held) {"),
    "provider: one that a cluster lists is of any account": (C, "if !listed.iter().all(held) {", 'if listed.iter().any(|p| self.named("aws_ecs_capacity_provider", "name", p, &Place::of(c)).is_empty()) {'),
    "provider: a cluster's strategy is of any account": (C, "if !own {\n                        hosts.add(", "if false && !own {\n                        hosts.add("),
    "names: one that may be there is there": (C, "found.iter().any(|r| Place::of(r).same(at))", "found.iter().any(|r| Place::of(r).near(at))"),
    "profile: one that may be the one is": (C, "let sure = profiles.iter().any(sure);\n        if !sure {", "let sure = profiles.iter().any(sure);\n        if false {"),
    "provider: managed machines have no role": (C, "extend(&mut hosts.roles, &own.found);", "extend(&mut hosts.roles, &[]);"),
    "untied: no group and no instance is a host": (C, "        Hosts {\n            machines,\n", "        machines.clear();\n        Hosts {\n            machines,\n"),
    "batch: no capability is Fargate": (C, '(on.is_empty() || on.iter().any(|c| *c != "FARGATE"))', '(on.iter().any(|c| *c != "FARGATE"))'),
    "batch: the host's role is not its": (C, "                    extend(&mut hosts.roles, &of.found);\n                    hosts.tied", "                    hosts.tied"),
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
    "deny: of the second action is not read": (I, '                                        || w.also.iter().any(|(action, on)| {\n                                            by.covers_every(', '                                        || w.also.iter().take(0).any(|(action, on)| {\n                                            by.covers_every('),
    "deny: of some ARNs is of all": (I, "by.covers_every(r.action, &Template(&w.on))", "by.covers_some(r.action, &Template(&w.on))"),
    "pattern: the rows of compute that is not there count": (I, '            RowReading::Way(_) => self.declared.iter().any(|d| !d.ways_of(row).is_empty()),', '            RowReading::Way(_) => true,'),
    "pattern: a template's pass counts": ("iam_aws/resource.rs", "return row.deed != Deed::Pass && self.live(row);", "return self.live(row);"),
    "note: the trust of a role that runs is not modeled": (I, "&& !self.p.compute.runs(&role.address, s)", ""),
    "note: an action that is read is noted": (N, "mine.retain(|r| !self.compute.reads(r));", ""),
    "note: what is outside the state is not": (N, "a.read = reading_of(a).is_some() || is_read_of_clusters(a);", "a.read = true;"),
    "note: a target group is not named": (C, "if known.is_empty() || roles.is_empty() {", "if true {"),
}

R, T, G, D = "compute_gcp.rs", "gcp_names.rs", "iam_gcp.rs", "iam_gcp/deny.rs"
E, Y = "compute_aws/eks.rs", "compute_aws/aws_auth.rs"
EKS = {
    "node: one that the state does not show is not let in": (E, "            c.admitted.push((Caller::Set(&r.address), c.say));\n", "            let _ = r;\n"),
    "cluster: Auto Mode that is not stated is off": (E, 'if !r.attrs.has("compute_config") {', "if false {"),
    "place: the id gives the account": (E, 'let own = ["arn", "access_entry_arn", "association_arn"];', 'let own = ["arn", "access_entry_arn", "association_arn", "principal_arn"];'),
    "issuer: the path does not count": (E, 'format!("eks:{region}/{path}")', '{ let _ = path; format!("eks:{region}/") }'),
    "issuer: the other host is another issuer": (E, 'let rest = ["oidc.eks.", "oidc-eks."];', 'let rest = ["oidc.eks.", "oidc.eks."];'),
    "issuer: an unknown one is none": (E, "        let found = self.unclaimed(providers, known, &c.at);", "        let found: Vec<String> = self.unclaimed(providers, known, &c.at).into_iter().take(0).collect();"),
    "issuer: an unknown one may be another cluster's": (E, "&& !known.contains(&key)", "&& (true || known.contains(&key))"),
    "issuer: an unknown one may be of any Region": (E, "region.is_some_and(|r| may_share_account(Some(r), at.region))", "region.is_some_and(|r| may_share_account(Some(r), None))"),
    "issuer: a known one is every one": (E, "let mine = providers.iter().filter(|p| own.contains(&issuer_key(p)));", "let mine = providers.iter().filter(|p| own.contains(&issuer_key(p)) || true);"),
    "issuer: the identity is not in runsAs": (I, "let of_pods = c.issuers.iter().filter_map(", "let of_pods = c.issuers.iter().take(0).filter_map("),
    "issuer: the subject of the trust is still a note": (C, "issuer.is_some_and(|i| self.issuers.contains(&eks::issuer_key(i)))", "issuer.is_some_and(|i| self.issuers.contains(&eks::issuer_key(i)) && false)"),
    "issuer: the subject of no trust is a note": (C, "issuer.is_some_and(|i| self.issuers.contains(&eks::issuer_key(i)))", "issuer.is_some()"),
    "cluster: a name of any account and Region": (E, "c.at.near(at) && (name.is_none()", "(name.is_none()"),
    "cluster: any name": (E, "(name.is_none() || c.name.is_none() || c.name == name)", "(name.is_none() || c.name.is_none() || c.name == name || true)"),
    "cluster: one that only may be there is the one": (E, "c.name == name && c.at.same(at)", "c.name == name && c.at.near(at)"),
    "cluster: a thing with no name names the first": (E, "c.of.is_some() && name.is_some() && c.name == name", "c.of.is_some() && (name.is_none() || c.name == name)"),
    "cluster: one that is not in the state has no pods": (E, "own.extend(&self.trusting(CAPABILITIES, at.account));\n            for r in &own.found {", "own.found.clear();\n            for r in &own.found {"),
    "cluster: a role of a capability is not run where the cluster is not shown": (E, "            own.extend(&self.trusting(CAPABILITIES, at.account));\n", ""),
    "cluster: whether it is held is not asked": (E, "if self.clusters_of(clusters, name, &at).sure || clusters.iter().any(held) {", "if true || clusters.iter().any(held) {"),
    "cluster: Auto Mode is not read": (E, 'match auto.text("node_role_arn") {', 'match auto.text("node_role_arn").filter(|_| false) {'),
    "cluster: Auto Mode without its role has none": (E, 'Auto Mode makes nodes of it";\n                    self.any_nodes(&mut c, what, out);', 'Auto Mode makes nodes of it";\n                    let _ = what;'),
    "cluster: Auto Mode that is off is on": (E, 'if auto.flag("enabled") == Some(false) {', 'if false {'),
    "cluster: no nodes shown is no role": (E, "            if !c.shown {", "            if false {"),
    "cluster: the machines of no component are not its": (E, "        if c.bare {", "        if false {"),
    "cluster: every machine is its": (E, "        if c.bare {", "        if true {"),
    "node: it does not write the cluster": (E, "            c.admitted.push((Caller::Set(&r.address), by));\n        }\n        c.own.add(roles.proved_if(of_it));", "            let _ = r;\n        }\n        c.own.add(roles.proved_if(of_it));"),
    "node: it is not in runsAs": (E, "        c.own.add(roles.proved_if(of_it));", "        let _ = (roles.notes, of_it);"),
    "node: a group whose cluster is open shows the nodes": (E, "                c.given.add_beside(&n.address);\n                c.shown |= of.sure;", "                c.given.add_beside(&n.address);\n                c.shown = true;"),
    "node: a group shows no nodes": (E, "                c.given.add_beside(&n.address);\n                c.shown |= of.sure;", ""),
    "node: the role of Fargate is not let in": (E, "                self.admit_arn(c, role, &f.address);", "                let _ = role;"),
    "node: the tag of a group is not read": (E, "self.joins(c, g.of, &g.own.found, of.sure, out);", "self.joins(c, g.of, &[], of.sure, out);"),
    "node: the tag of an instance is not read": (E, "self.joins(c, i, &roles, of.sure, out);", "self.joins(c, i, &[], of.sure, out);"),
    "node: a machine with the tag does not write": (E, "            c.admitted.push((Caller::Set(&r.address), &machine.address));", "            let _ = r;"),
    "principal: a path in the state is no match": (E, "own.split_once(kind).and_then(|(_, n)| n.rsplit('/').next()) == name", "own.split_once(kind).map(|(_, n)| n) == name"),
    "principal: a name of any account": (E, "&& account_in(Some(own)) == account_in(Some(arn))", ""),
    "principal: one without its ARN is not it": (E, 'None => r.attrs.text("name") == name,', "None => false,"),
    "pods: the target role is not run": (E, "std::iter::once(role).chain(target).collect()", "std::iter::once(role).chain(target.filter(|_| false)).collect()"),
    "pods: the role of an association is not run": (E, "std::iter::once(role).chain(target).collect()", "std::iter::once(role).take(0).chain(target).collect()"),
    "pods: the role of an add-on is not run": (E, 'let role = role.map(|v| (Some(v), ""));', 'let role = role.map(|v| (Some(v), "")).filter(|_| false);'),
    "pods: the associations of an add-on are not read": (E, '.map(|b| (b.text("role_arn"), PODS))', '.map(|b| (b.text("role_arn"), PODS)).take(0)'),
    "pods: the role of a capability is not run": (E, '_ => vec![(r.attrs.text("role_arn"), CAPABILITIES)],', "_ => Vec::new(),"),
    "pods: an unknown role is none": (E, "                            service,\n                            c.at.account,\n                        ),\n                    };", "                            \"x\",\n                            c.at.account,\n                        ),\n                    };"),
    "entry: an unknown principal is nobody": (E, "(None, _) => self.admit_every(c, &PRINCIPALS, &e.address),", "(None, _) => {}"),
    "entry: a group gives nothing": (E, "} else if !groups.is_empty() {", "} else if false {"),
    "entry: unknown groups are none": (E, '} else if !e.attrs.has("kubernetes_groups") {', "} else if false {"),
    "entry: an unknown type is STANDARD": (E, "let why = if kind.is_none() {", "let why = if false {"),
    "entry: nodes are not let in": (E, '} else if kind != Some("STANDARD") {', "} else if false {"),
    "entry: any entry writes": (E, "            } else {\n                None\n            };\n            for i in &of.clusters {\n                let c = &mut clusters[*i];\n                if nodes {", "            } else {\n                Some(String::new())\n            };\n            for i in &of.clusters {\n                let c = &mut clusters[*i];\n                if nodes {"),
    "entry: the role of nodes is not run": (E, "                if nodes {", "                if false {"),
    "entry: a STANDARD one is of nodes": (E, 'let nodes = !matches!(kind, Some("STANDARD" | "FARGATE_LINUX"));', 'let nodes = !matches!(kind, Some("FARGATE_LINUX"));'),
    "policy: View writes": (E, "if policy == Some(VIEW) {", "if false {"),
    "policy: only the known ones write": (E, "if policy == Some(VIEW) {", "if !policy.is_some_and(|p| WRITING.contains(&p)) {"),
    "policy: an unknown principal is nobody": (E, "None => self.admit_every(c, &PRINCIPALS, &a.address),", "None => {}"),
    "aws-auth: only the first resource type": (E, '            "kubernetes_config_map_v1",\n', ""),
    "aws-auth: a manifest is not read": (E, 'm.text("kind") == Some("ConfigMap")', 'm.text("kind") == Some("x")'),
    "aws-auth: a cluster in the mode API reads it": (E, "filter(|i| clusters[*i].mode != Some(\"API\"))", "filter(|_| true)"),
    "aws-auth: an unknown mode is API": (E, "filter(|i| clusters[*i].mode != Some(\"API\"))", "filter(|i| clusters[*i].mode.is_some_and(|m| m != \"API\"))"),
    "aws-auth: null is no key": (E, "Some(d) if d.is_null(key) => None,", "Some(d) if d.is_null(key) => Some(Vec::new()),"),
    "aws-auth: no data is no mapping": (E, "                    None => None,\n                    Some(d) if d.is_null(key)", "                    None => Some(Vec::new()),\n                    Some(d) if d.is_null(key)"),
    "aws-auth: one that is not read maps nobody": (E, "                            self.admit_every(c, &[ty], by);", "                            let _ = ty;"),
    "aws-auth: one that is not read has no nodes": (E, 'if ty == "aws_iam_role" {\n                                let what', 'if false {\n                                let what'),
    "aws-auth: the role of nodes is not run": (E, 'if one.groups.iter().any(|g| g == "system:nodes") {', "if false {"),
    "aws-auth: of several clusters it shows the nodes": (E, "c.shown |= alone;", "c.shown |= alone || true;"),
    "aws-auth: no group writes": (E, "        if one.groups.is_empty() {\n            return;\n        }\n", ""),
    "aws-auth: only system:masters writes": (E, "        if one.groups.is_empty() {", '        if !one.groups.iter().any(|g| g == "system:masters") {'),
    "group: the role of its cluster's pods is not its": (E, "                own.extend(&c.own.found);", "                let _ = &c.own.found;"),
    "group: the identity of its cluster is not its": (E, "                    if !of_pods.contains(p) {", "                    if false {"),
    "group: who is let into its cluster does not write it": (E, "                    out.admit(who, by, &n.address);", "                    let _ = (who, by);"),
    "group: the mode of the cluster does not count": (E, 'let config = c.mode == Some("CONFIG_MAP");', "let config = false;"),
    "group: an unknown mode has no entries": (E, 'let config = c.mode == Some("CONFIG_MAP");', 'let config = !matches!(c.mode, Some("API" | "API_AND_CONFIG_MAP"));'),
    "group: the least capacity is not asked": (E, 'let least = least.iter().find_map(|s| s.int("min_size"));', "let least: Option<i64> = least.iter().find_map(|_| None);"),
    "group: a new version of it needs nothing": (E, '        vec![("ec2:CreateLaunchTemplateVersion", template)],', '        {\n            let _ = template;\n            Vec::new()\n        },'),
    "IAM: a Deny keeps out whom the cluster lets in": (I, "if d == Deed::Write && self.is_admitted(who, x.address) {", "if false {"),
    "IAM: a boundary keeps out whom the cluster lets in": (I, "                    self.past_boundary.entry(*set).or_default().push(write);\n                }\n                Caller::Other", "                    let _ = write;\n                }\n                Caller::Other"),
    "IAM: whom the cluster lets in writes nothing": (I, "                        d.allow.push(write.clone());\n                    }\n                    self.past_boundary", "                        let _ = d;\n                    }\n                    self.past_boundary"),
    "IAM: a principal of elsewhere writes nothing": (I, "                        self.give_outside(&identity, &[write]);\n                    }\n                    _ => self.notes.add(\n                        a.by,", "                        let _ = (&identity, &[write]);\n                    }\n                    _ => self.notes.add(\n                        a.by,"),
    "IAM: an SCP keeps out whom the cluster lets in": ("iam_aws/org.rs", "allow.get_or_insert_with(Vec::new).extend(writes);", "let _ = writes;"),
}

K, X = "compute_gcp/gke.rs", "iam_gcp/gke.rs"
GKE = {
    "cluster: auto-provisioning that is not stated is off": (K, 'if !r.attrs.has("cluster_autoscaling") {', "if false {"),
    "node: null is nobody the state names": (K, 'None if !config.is_null("service_account") && !config.has("service_account") => {', "None => {"),
    "node: a missing account is the default one": (K, 'None if !config.is_null("service_account") && !config.has("service_account") => {', "None if false => {"),
    "node: a node pool without its nodes runs as nobody": (K, "    if out.is_empty() {", "    if false {"),
    "member: the form serviceAccount is not read": (K, 'let who = member.strip_prefix("serviceAccount:")?;', 'let who = member.strip_prefix("x:")?;'),
    "member: the form principalSet is not read": (K, ' || member.starts_with("principalSet://")', ""),
    "member: every pool is one of GKE": (K, "return pool.ends_with(POOL).then_some(pool);", "return Some(pool);"),
    "cluster: an id that is only its name is enough": (K, 'c.id() == Some(text) && c.attrs.text("name") != Some(text)', "c.id() == Some(text)"),
    "cluster: an id is not read": (K, 'c.id() == Some(text) && c.attrs.text("name") != Some(text)', "false"),
    "cluster: one without a name is no node pool's": (K, "        return Same::Maybe;", "        return Same::No;"),
    "cluster: its own node pools are not read": (K, "        for (n, _) in &own {", "        for (n, _) in own.iter().take(0) {"),
    "cluster: a node pool that may be its is not read": (K, ".filter(|(_, same)| *same != Same::No)", ".filter(|(_, same)| *same == Same::Yes)"),
    "cluster: the listed node pools are not read": (K, "            for config in configs {\n                own_attribute(node(config, r));\n            }", "            let _ = configs;"),
    "cluster: a listed node pool without its nodes runs as nobody": (K, "            if configs.is_empty() {", "            if false {"),
    "cluster: the first node pool is not read": (K, 'for config in r.attrs.blocks("node_config") {', 'for config in r.attrs.blocks("x") {'),
    "cluster: the deleted node pool is read": (K, "if !(deleted && others) {", "if true {"),
    "cluster: a deleted node pool is alone": (K, "if !(deleted && others) {", "if !deleted {"),
    "cluster: auto-provisioning that is off is on": (K, 'if auto.flag("enabled") == Some(false) && !c.autopilot {', "if false {"),
    "cluster: auto-provisioning is not read for Autopilot": (K, 'if auto.flag("enabled") == Some(false) && !c.autopilot {', 'if auto.flag("enabled") == Some(false) {'),
    "cluster: auto-provisioning without an account is nobody": (K, "            if defaults.is_empty() {", "            if false {"),
    "cluster: Autopilot runs as nobody": (K, "        if c.autopilot && c.runs.is_empty() {\n            add(&mut c.runs, Runs::Default(r));", "        if c.autopilot && c.runs.is_empty() {\n            add(&mut c.runs, Runs::Nobody);"),
    "cluster: node pools that it does not list are none": (K, 'if !r.attrs.has("node_pool") || c.runs.is_empty() {', "if c.runs.is_empty() {"),
    "cluster: no nodes at all is nobody": (K, 'if !r.attrs.has("node_pool") || c.runs.is_empty() {', 'if !r.attrs.has("node_pool") {'),
    "cluster: Autopilot has machines": (K, "machines: !c.autopilot,", "machines: true,"),
    "cluster: nodes are no machines": (K, "machines: !c.autopilot,", "machines: false,"),
    "pool: the cluster's own is not read": (K, ".map(|p| Runs::Pool(Some(p)))", ".map(|_| Runs::Nobody)"),
    "pool: the cluster's own is each": (K, ".map(|p| Runs::Pool(Some(p)))", ".map(|p| Runs::Pool(Some(p).filter(|_| false)))"),
    "pool: none that is stated is unknown": (K, "if r.attrs.has(CONFIG) && configs.is_empty() && !autopilot {", "if false {"),
    "pool: one that is not stated is none": (K, "if r.attrs.has(CONFIG) && configs.is_empty() && !autopilot {", "if configs.is_empty() && !autopilot {"),
    "pool: a config without its pool is none": (K, "if r.attrs.has(CONFIG) && configs.is_empty() && !autopilot {", "if r.attrs.has(CONFIG) && !autopilot {"),
    "pool: Autopilot may have none": (K, "if r.attrs.has(CONFIG) && configs.is_empty() && !autopilot {", "if r.attrs.has(CONFIG) && configs.is_empty() {"),
    "node pool: it does not run as its cluster": (K, "        for one in of.iter().flat_map(|c| &c.runs) {", "        for one in of.iter().take(0).flat_map(|c| &c.runs) {"),
    "node pool: the cluster that may be its is it": (K, ".find(|(_, s)| *s == Same::Yes)", ".find(|(_, s)| *s != Same::No)"),
    "node pool: one without its cluster runs as its own account alone": (K, "        if sure.is_none() {\n            add(\n                &mut runs,\n                Runs::Unknown {\n                    of: n,\n                    nobody: false,\n                },\n            );\n            add(&mut runs, Runs::Pool(None));", "        if sure.is_none() {"),
    "node pool: that of an Autopilot cluster has machines": (K, "machines: !sure.is_some_and(|c| c.autopilot),", "machines: true,"),
    "second: it is not asked for": (X, "        some => Need::Beside(some),", "        some => { let _ = Need::Beside(some); Need::Nothing }"),
    "second: it counts on another cluster": (G, "seconds.contains(&(holder.clone(), *p, target.clone()))", "seconds.iter().any(|(h, q, _)| *h == holder && q == p)"),
    "second: each is needed": (G, "if !one_of.iter().any(has) {", "if !one_of.iter().all(has) {"),
    "create: it asks for no actAs": (G, "|| (need == Need::ActAsAny && held.is_none())", ""),
    "create: it gives the identities of each pool": (X, "project.is_some_and(|p| projects.iter().any(|x| x == p))", "project.is_some()"),
    "update: it gives the identities where no cluster is": (G, "if kind == Kind::PoolsOfClusters {", "if false {"),
    "identities: nobody may take one": (G, "self.outside.get(&label, || base).trusts = None;", "self.outside.get(&label, || base);"),
    "identities: a deny over the project protects them": (G, "Identity::Credential(label) if self.pools.contains(label) => false,", "Identity::Credential(label) if self.pools.contains(label) => true,"),
    "identities: actAs on one is asked for": (G, "runs.iter().filter(|x| !matches!(x, Runs::Pool(_)))", "runs.iter()"),
    "nodes: they are written without actAs": (G, "            (Deed::Write, Kind::Nodes) if permission != \"compute.instanceGroupManagers.update\" => {\n                Need::ActAs", "            (Deed::Write, Kind::Nodes) if permission != \"compute.instanceGroupManagers.update\" => {\n                Need::Nothing"),
    "nodes: a new template puts no account on them": (G, "let kinds = [Kind::Group, Kind::Nodes];", "let kinds = [Kind::Group, Kind::Group];"),
    "place: a zone is a region": (R, "if letter.len() == 1 && region.contains('-')", "if letter.is_empty() && region.contains('-')"),
    "note: a cluster of another project is there": (N, 'k.key == "gke" && on.is_empty()', 'k.key == "gke" && of_kind.is_empty()'),
    "note: what is read has its note still": (N, "        if act.read {\n            on.clear();", "        if false {\n            on.clear();"),
}

GOOGLE_TESTS = ["terraform_compute_gcp", "terraform_gcp_names", "terraform_compute", "terraform_pgsecure"]
# What looks for a mistake of each family: a random check, its states, and the tests.
FAMILIES = {
    "aws": ("hosts.py", "1500", ["terraform_compute_aws", "terraform_compute", "terraform_compute_drift"]),
    "eks": ("eks.py", "1500", ["terraform_eks", "terraform_compute"]),
    "google": ("groups.py", "1500", GOOGLE_TESTS),
    "gke": ("gke.py", "1500", ["terraform_gke", "terraform_compute", "terraform_compute_gcp"]),
    "given": ("given.py", "4500", ["terraform_given", "terraform_compute_gcp", "terraform_gke"]),
    # The number of its states, which canary.py takes as its seed.
    "canary": ("canary.py", "915", ["terraform_given"]),
    "net": ("net.py", "3000", ["terraform_compute_network", "terraform_compute_drift", "terraform_compute", "terraform_compute_aws", "terraform_compute_gcp", "terraform_pgsecure"]),
    "field": ("oracle.py", "300", ["code_from"]),
    "code": ("code_from.py", "6000", ["terraform_code", "terraform_compute_gcp", "cost"]),
}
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
    "analysis: a group alone does not start it": (R, "        t => GROUPS.contains(&t) ||", "        t => false ||"),
    "analysis: an account that is not given does not start it": (R, "            matches!(of_service(r), Runs::Default(_) | Runs::Unknown { .. })", "            false"),
    "version: none is nobody": (R, "        if versions.is_empty() {", "        if false && versions.is_empty() {"),
    "version: without a template is nobody": (R, '                lacks.push("the template of a version".to_string());\n', ""),
    "version: only the first is read": (R, "        for v in versions {", "        for v in versions.into_iter().take(1) {"),
    "version: a template that may be the one is not read": (R, "                if same == Same::No {", "                if same != Same::Yes {"),
    "version: a template that may be the one is it": (R, "                if same == Same::Yes {", "                if same != Same::No {"),
    "version: a missing template is nobody": (R, '                lacks.push(format!("the template {}", path(link)));', ""),
    "version: a template without the block is nobody": (R, '                    None => lacks.push(format!("the service account of {}", t.address)),', "                    None => {}"),
    "version: some machine of an unknown template has an account": (R, "                of: group,\n                nobody: true,", "                of: group,\n                nobody: false,"),
    "version: the default account is the template's": (R, "                        add(Runs::Default(group), one && same == Same::Yes);\n", ""),
    "version: the default account is the group's": (R, "                            add(Runs::Default(t), false);\n", ""),
    "note: an older template": (R, 'if policy != Some("PROACTIVE") {', "if policy.is_none() && false {"),
    "note: the backend service": (R, "if nobody || serves.is_empty() {", "if true || serves.is_empty() {"),
    "note: a template that is read is not modeled": (R, "        self.folded.contains(address)", "        self.folded.contains(address) && false"),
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
    "project: only the attribute gives it": (T, 'let all = [own, in_name("id"), in_name("self_link"), cluster];', "let all = [own, None, None, cluster];"),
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
    "attached: where there is no group": (G, ".any(|k| !self.compute_under(*k, one).is_empty())", ".any(|k| !self.compute_under(*k, one).is_empty() || true)"),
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
V, VA, VG, S, RD, IS, L, TF = ("given.rs", "given/aws.rs", "given/google.rs", "secrets.rs", "iam_gcp/reads.rs", "iam_sets.rs", "logins.rs",
                               "../../../infracle-cli/src/tfstate.rs")
GIVEN = {
    # What a state shows of a value.
    "form: a missing map is none": (V, '            Form::Null if !needed => {\n                self.null(what, false);\n                return Said::Nothing;\n            }\n            _ => self.lack(format!("the state does not give {what}")),\n        }\n        Said::Unknown\n    }\n\n    /// The text', '            Form::Null if !needed => {\n                self.null(what, false);\n                return Said::Nothing;\n            }\n            _ => {},\n        }\n        Said::Nothing\n    }\n\n    /// The text'),
    "form: a null map is none": (V, '            Form::Null if !needed => {\n                self.null(what, false);\n                return Said::Nothing;\n            }\n            _ => self.lack(format!("the state does not give {what}")),\n        }\n        Said::Unknown\n    }\n\n    /// The text', '            Form::Null if !needed => {\n                return Said::Nothing;\n            }\n            _ => self.lack(format!("the state does not give {what}")),\n        }\n        Said::Unknown\n    }\n\n    /// The text'),
    "form: a null in a map is none": (V, 'Value::Null => self.lack(format!("the state does not give a value in {what}")),', "Value::Null => {}"),
    "form: a null in a list is none": (V, "                if l.contains(&Value::Null) {", "                if false {"),
    "form: a masked value is one": (V, "            Value::String(t) if is_masked(t) => {\n                self.lack(", "            Value::String(t) if false && is_masked(t) => {\n                self.lack("),
    "form: a masked text is one": (V, 'Form::Is(Attr::Text(t)) if is_masked(t) => self.lack(format!("{what} is masked")),', 'Form::Is(Attr::Text(t)) if false && is_masked(t) => self.lack(format!("{what} is masked")),'),
    "form: a variable without a value is none": (V, "            Some(Value::Null) | None => {\n                self.lack_all(", "            Some(Value::Null) | None => {\n                let _ = ("),
    "form: a list that is not there is none": (V, '        if !is_whole_list(attrs, name) {\n            self.lack_code(what);\n            self.lack_all(', '        if !is_whole_list(attrs, name) {\n            self.lack_code(what);\n            let _ = ('),
    "form: blocks that are not there are none": (V, "        if !is_whole_list(attrs, name) {\n            self.lack(", "        if !is_whole_list(attrs, name) {\n            let _ = ("),
    "form: what a block leaves out is none": (V, '                    self.lack_all(format!("the state does not give {name} in {what}"));\n                }\n                Some(Value::Null)', '                }\n                Some(Value::Null)'),
    "form: a command that a block leaves out is none": (V, '                    self.lack(format!("the state does not give {name} in {what}"));\n                }\n                None =>', '                }\n                None =>'),
    "form: a null in a block has no note": (V, '                    self.null(&format!("{name} in {what}"), is_any(name, &CODE));', ''),
    "form: what a block withholds is none": (V, "                Some(Value::String(t)) if t == WITHHELD => {", "                Some(Value::String(t)) if false && t == WITHHELD => {"),
    "form: a null that is withheld is one": (TF, "        Value::Null => withheld(k),", "        Value::Null => false && withheld(k),"),
    "form: a mark in a block is not read": (TF, "attrs(o, marks.and_then(Value::as_object))", "attrs(o, None)"),
    "JSON: one that does not parse is none": (V, "                        self.lack_all(format!(\"{what} is no JSON\"));", ""),
    "JSON: one that is not there is none": (V, '            _ => {\n                self.lack_code(what);\n                self.lack_all(format!("the state does not give {what}"));\n            }\n        }\n    }\n\n    /// Each container', '            _ => {\n                self.lack_code(what);\n            }\n        }\n    }\n\n    /// Each container'),
    "user data: a hash is a text": (V, "        if is_hash && !coded {", "        if false && is_hash && !coded {"),
    "user data: a mask is a text": (V, "        if is_masked(bare) {", "        if false && is_masked(bare) {"),
    "user data: what is no text is none": (V, '                self.lack(format!("{what} is compressed, or no text"));', ''),
    "user data: what is no Base64 is none": (V, '                self.lack(format!("{what} is no Base64"));', ""),
    "user data: the attribute that is missing is null": (V, "Form::Absent => missing |= !is_coded,", "Form::Absent => missing |= false && is_coded,"),
    "user data: two that are missing are none": (V, '            (false, false) => {\n                self.lack_code(what);\n                self.lack(format!("the state does not give {what}"));', '            (false, false) => {\n                self.lack_code(what);'),
    "user data: another version of the template": (C, "    held.then_some(()).ok_or_else(|| {", "    (held || true).then_some(()).ok_or_else(|| {"),
    "secrets: one the state does not name is none": (VA, "        secrets.extend(all.iter().map(|r| &r.address));", ""),
    "secrets: one of Google that it does not name is none": (VG, "        secrets.extend(all.iter().map(|s| &s.address));", ""),
    "secrets: one outside the state has no note": (VA, "        if !sure {\n", "        if false {\n"),
    "secrets: one of Google outside the state has no note": (VG, "        if !found.iter().any(|(_, same)| *same == Same::Yes) {", "        if false {"),
    "secrets: the key of its JSON is of its name": (VA, "let text = if is_secret { whole(text) } else { text };", ""),
    "secrets: an ARN has its six characters": (VA, "own == arn || (is_secret && short.is_some_and(|(front, _)| front == arn))", "own == arn"),
    "secrets: a name of any account and Region": (VA, "                false if by_name(r, text) => near(r),", "                false if by_name(r, text) => Near::Yes,"),
    "secrets: a parameter that is one is a parameter": (VA, "Some((_, secret)) => (true, secret),", "Some((_, _)) => (false, t.as_str()),"),
    "secrets: a parameter is shown": (V, "                value: Value::Array(vec![Value::Object(parameters), Value::Array(shown)]),\n                shown: false,", "                value: Value::Array(vec![Value::Object(parameters), Value::Array(shown)]),\n                shown: true,"),
    "secrets: a parameter without a value is none": (VA, "                    let lack = format!(\"the state does not give the value of {}\", r.address);\n                    reading.lacks_inside.insert(lack);", ""),
    "secrets: a policy closes them": (IS, "            admits.push(Item::on(Deed::Read, set.clone()));", "            let _ = (&admits, Item::on(Deed::Read, set.clone()));"),
    "secrets: a guardrail closes them": (IS, "    if !outside.guards.iter().any(binds) {", "    if true || !outside.guards.iter().any(binds) {"),
    "secrets: a guardrail on everyone binds nobody else": (IS, "        g.bounds.extend(others.iter().cloned());", ""),
    "secrets: their key is asked for": (IS, "                reads.extend(needed.map(|(k, _)| k.clone()));", "                drop(needed);"),
    # The matcher.
    "match: the name of a variable decides": (S, "            true => urls_with_login(&leaf.text),", "            true => leaf.credentials(),"),
    "match: an address alone gives the login": (S, "                if !f.plain {\n                    f.holds.insert(i);", "                if true {\n                    f.holds.insert(i);"),
    "match: an id alone gives the user": (S, "if secret || (id && !f.plain) {", "if secret || id {"),
    "match: a URL of another user gives nothing": (S, "        if itself {\n", "        if false && itself {\n"),
    "match: beside an address the unknown password gives nothing": (S, "        if may_open(i) {", "        if false && may_open(i) {"),
    "match: the Base64 of a short password is none": (S, "if coded || forms.iter().any(word) {", "if forms.iter().any(word) {"),
    "match: a short password is none on Google": (S, "let some = if dbs[i].google { f.short } else { f.texts };", "let some = f.texts;"),
    "match: an address without a password has no note": (S, '                "it names the address of {address}, and no password of it that the state gives; one of a \\\n                 user that is in no state is not read"', '                "it names {address}"'),
    "match: what cannot be compared has no note": (S, "        if !lacks.is_empty() {\n            remarks.insert(", "        if !lacks.is_empty() {\n            drop("),
    "match: the note is for who is inside alone": (S, '        notes.extend(more.map(|n| format!("for whoever may read its settings, {n}")));', "        drop(more);"),
    "match: a compressed part is a text": (S, "        to.packed |= is_packed(text);", ""),
    "match: a file in a script is a text": (S, "        for v in objects_in(text) {", "        for v in objects_in(text).into_iter().take(0) {"),
    "match: a word beside the address is nothing": (S, "            unmatched_words(f, leaf, known);", "            let _ = unmatched_words;"),
    "match: a word beside the address of a database after its port": (S, "true => words.extend(", "true => drop("),
    "match: a password in a line of pgpass is cut": (S, "words.extend(fields.nth(3).filter(|_| is_at(host)));", "let _ = (fields.nth(3), host);"),
    "match: lines of one width are no file": (S, "        if full.len() > 1 {\n            out.push(full.concat());\n        }\n", ""),
    "match: a shorter last line is of no file": (S, "            out.push(full.concat() + last);", "            let _ = last;"),
    "match: lines with a backslash between them are none": (S, ".take(1 + usize::from(plain != text))", ".take(1)"),
    "match: a secret that is cut is one word": (S, "    read_text(text, None, 0, 0, &mut words);", "    words.out.push(Leaf {\n        object: 0,\n        key: None,\n        text: text.to_string(),\n    });"),
    "who: a job has nothing of its host": (VA, "        for r in &sources.hosts {", "        for r in sources.hosts.iter().take(0) {"),
    "who: a host that is not shown gives nothing": (VA, "        for lack in &sources.lacks_hosts {", "        for lack in sources.lacks_hosts.iter().take(0) {"),
    "who: what the host of a job is given is shown": (VA, '        reading.inside = true;\n        reading.sure = false;', '        reading.sure = false;'),
    "who: every host of a task is shown": (C, "            if t.hosts.untied {\n                let lack", "            if false {\n                let lack"),
    "who: every host of a job is shown": (C, "            let lack = \"the state does not show every host its jobs run on\";\n            hosts.lacks.push(lack.to_string());", ""),
    "who: an environment on Fargate has a template": (C, 'if matches!(c.text("type"), Some("FARGATE" | "FARGATE_SPOT")) {', "if false {"),
    "who: an environment that names no template has none": (C, 'if !c.has("launch_template") && !c.is_null("launch_template") {\n                    let lack = "the state does not say which launch template its hosts', 'if false {\n                    let lack = "the state does not say which launch template its hosts'),
    "note: what is not read and gives nothing has none": (S, "if some && !unread.is_empty() && inside.assumed.is_empty() {", "if false && some && !unread.is_empty() && inside.assumed.is_empty() {"),
    "note: a file of variables has none": (V, "        for f in files.as_array().into_iter().flatten() {", "        for f in files.as_array().into_iter().flatten().take(0) {"),
    "note: the credentials of a registry have none": (V, 'if same_key(k, "repository_credentials") && v.is_object() {', "if false {"),
    "note: the credentials of a registry of a build have none": (VA, "    if registries.next().is_some() {", "    if false && registries.next().is_some() {"),
    "note: what a hook is told has none": (VA, "            if hooks.any(", "            if false && hooks.any("),
    "note: the token of a repository has none": (VA, "            if sources.any(", "            if false && sources.any("),
    "note: a reference in a stack has none": (VA, "if to.pieces.iter().any(resolves) {", "if false && to.pieces.iter().any(resolves) {"),
    "note: a build specification of the source has none": (VA, "    if elsewhere {\n", "    if false && elsewhere {\n"),
    # Who gets it.
    "who: what is for who is inside is shown": (S, "for p in g.pieces.iter().filter(|p| p.shown || inside) {", "for p in g.pieces.iter() {"),
    "who: what is shown is not for who is inside": (S, "for p in g.pieces.iter().filter(|p| p.shown || inside) {", "for p in g.pieces.iter().filter(|p| p.shown) {"),
    "who: the containers of a host have nothing of it": (L, "own.chain(g.beside.iter().map(|a| (a, false)))", "own.chain(g.beside.iter().map(|a| (a, false)).take(0))"),
    "who: no login is shown": (L, "        if !shown.is_empty() {", "        if false && !shown.is_empty() {"),
    "who: an instance reads nothing of its project": (VG, "            for r in compute_gcp::project_metadata(ids, this) {", "            for r in compute_gcp::project_metadata(ids, this).into_iter().take(0) {"),
    "who: another project's metadata is read": ("compute_gcp.rs", "        let theirs = gcp_names::projects_written(m);\n        gcp_names::same_project(ids, of, &theirs) != Same::No", "        let theirs = gcp_names::projects_written(m);\n        gcp_names::same_project(ids, of, &theirs) != Same::No || true"),
    "who: a viewer of clusters reads each": (RD, "            is_missing\n", "            true || is_missing\n"),
    "who: nodes that the state does not give show nothing": (RD, "            is_missing\n", "            false && is_missing\n"),
    "who: a viewer of pods reads each cluster": (RD, "in_clusters(given::is_workload)", "(in_clusters(given::is_workload) || true)"),
    "who: a viewer of config maps reads each cluster": (RD, "            in_clusters(given::is_config_map)", "            in_clusters(given::is_config_map) || true"),
    "who: a viewer of projects reads each machine": (RD, "!compute_gcp::project_metadata(ids, r).is_empty()", "(!compute_gcp::project_metadata(ids, r).is_empty() || true)"),
    "who: a grant on a service lists it": (G, "ABOVE.contains(&permission) || reads::LISTS.contains(&permission)", "ABOVE.contains(&permission)"),
    "who: an add-on without settings is read": (E, "                if a.attrs.is_set(key) || a.attrs.is_partial(key) || !has_none {", "                if true || a.attrs.is_set(key) || a.attrs.is_partial(key) || !has_none {"),
    "who: a policy of a function shares it with nobody": (I, '    "lambda:GetFunctionConfiguration",\n', '    "x:Y",\n'),
    "who: a template of nodes that is not shown is none": (E, "            out.lacks.extend(lacks);\n", "            drop(lacks);\n"),
    "who: a template of a group that is not shown is none": (C, "                given.lacks.push(lack);\n                let rest", "                let rest"),
    "who: a definition that is not named is none": (C, '                given.lacks.push(lack.to_string());\n', ""),
    "who: a definition that is not shown is none": (C, "                own.add(self.unknown(&what, TASKS, at.account));\n                given.lacks.push(what);\n", "                own.add(self.unknown(&what, TASKS, at.account));\n"),
    "who: a connection is not read": (C, '            for c in found {\n                out.add_if(c, sure);\n            }', '            drop(found);\n            let _ = sure;'),
    "who: a connection that is not shown is none": (C, '                out.lacks\n                    .push(format!("the state does not show its connection {name}"));', ""),
    "who: connections that are not given are none": (C, 'if !r.attrs.has("connections") && !r.attrs.is_null("connections") {', "if false {"),
    "who: a trigger whose jobs are not given starts none": (C, 'let is_open = !t.attrs.has("actions");', "let is_open = false;"),
    "who: a trigger of another job gives its arguments": (C, "if named && Place::of(t).near(&at) {", "if Place::of(t).near(&at) || named {"),
    "who: a cluster has nothing of its nodes": (E, "                c.given.add_beside(&n.address);\n                c.shown", "                c.shown"),
    "who: the nodes have nothing of their cluster": (E, "                        given.add_beside(b);", "                        let _ = b;"),
    "who: a template of a managed group is not read": (R, '                self.source(group).add_if(t, same == Same::Yes);', '                let _ = (t, same);'),
    "who: an instance of its own is of each group": ("compute_gcp.rs", "    named.is_none() || own.contains(&named) || own.contains(&last)", "    true || named.is_none() || own.contains(&named) || own.contains(&last)"),
    "drift: a login that is not proved has to be there": ("drift.rs", "let lost = lost.filter(|k| !state.may_run_as.contains(*k)).count();", "let lost = lost.count();"),
    "drift: a login may be left out though it is proved": ("drift.rs", "            if lost > 0 || !found.is_subset(expected) {", "            if !found.is_subset(expected) {"),
}
W, H, S, F, M = "compute_aws/network.rs", "position.rs", "security.rs", "gcp_security.rs", "takers.rs"
DR, B, Q, NG = "drift.rs", "build.rs", "channels.rs", "compute_gcp/network.rs"
# The networks, the guards and the senders of the compute, and what `drift` lets a model leave out.
NET = {
    # ---- what else of the state says where something runs ----
    "fleet: its VPC is not read": (W, "            (Block::None, _) => None,\n            (_, Some(fleet))", "            _ if at.region.is_some() => None,\n            (Block::None, _) => None,\n            (_, Some(fleet))"),
    "fleet: one that the state does not hold has no network": (W, "            (Block::Given(_), None) => {\n                Some(", "            (Block::Given(_), None) if at.region.is_some() => None,\n            (Block::Given(_), None) => {\n                Some("),
    "fleet: whether there is one is no question": (W, "            (Block::Unsaid, None) => Some(self", "            (Block::Unsaid, None) if at.region.is_some() => None,\n            (Block::Unsaid, None) => Some(self"),
    "fleet: a build on one is outside too": (W, "                out = on;\n", "                out.add(on);\n"),
    "start: a target of a rule starts nothing": (W, '("aws_cloudwatch_event_target", "arn", None, "ecs_target"),', '("aws_cloudwatch_event_target", "arn", None, "x"),'),
    "start: a schedule starts nothing": (W, '                "ecs_parameters",', '                "x",'),
    "start: a pipe starts nothing": (W, '                "ecs_task_parameters",', '                "x",'),
    "start: a state machine starts nothing": (W, 'r.contains(":ecs:runTask")', 'r.contains(":ecs:x")'),
    "start: one that the state does not give is none": (W, "                if given.is_empty() && ecs && !none {", "                if given.is_empty() && ecs && !none && false {"),
    "start: a definition that is not given is none": (W, "            return Place::of(start.by).near(at);", "            return false;"),
    "start: by its family it is another definition": (W, "        theirs.any(|f| f.is_none_or(|f| f == family(name)))", "        theirs.any(|f| f.is_none_or(|f| f == name))"),
    "start: any definition is its own": (W, "        theirs.any(|f| f.is_none_or(|f| f == family(name)))", "        theirs.any(|f| f.is_none_or(|f| f == family(name) || true))"),
    "start: a network that is not given is none": (W, "                None => {\n                    let lack = format!(\n", "                None if of.region.is_some() => At::default(),\n                None => {\n                    let lack = format!(\n"),
    "start: a subnet that a run gives is none": (W, "            n if n == out.ids.len() => Rest::Nothing,", "            _ => Rest::Nothing,\n            #[allow(unreachable_patterns)]"),
    "Google: the nodes that a cluster makes have no account": (NG, "            for config in defaults {\n                machine.runs(gke::node(config, c));", "            for config in defaults {\n                let _ = gke::node(config, c);"),
    "Google: whether a cluster makes nodes is no question": (NG, '        machine.unsaid |= !c.attrs.has("cluster_autoscaling");\n', ""),
    "Google: a cluster that makes no nodes has their account": (NG, 'if auto.flag("enabled") == Some(false) && !autopilot {', 'if auto.flag("enabled") == Some(false) && !autopilot && false {'),
    "Google: an address that the group keeps is none": (NG, "                _ if kept == Some(true) => Some(true),\n                (Block::None, Block::None) => kept,", "                (Block::None, Block::None) => kept.filter(|k| !k).or(Some(false)),"),
    "Google: whether the group keeps one is no question": (NG, "        (!all.contains(&None)).then_some(false)", "        Some(false)"),
    "Google: an address of IPv6 that is not given is none": (NG, "                (Block::None, Block::None) => kept,", "                (Block::None, _) => kept,"),
    # ---- what the state proves ----
    "proved: a role of one name in several accounts": (C, "            Some(_) => BTreeSet::new(),\n", "            Some(_) => found.iter().map(|r| &r.address).collect(),\n"),
    "proved: the role of a node is that of the cluster": (E, "c.own.add(roles.proved_if(of_it));", "c.own.add(roles.proved_if(of_it || true));"),
    "proved: nothing is": (C, "        self.proved.extend(other.proved);\n", ""),
    "proved: the definition of another revision": (C, "self.definition_role(d).proved_if(held && of_it)", "self.definition_role(d)"),
    "proved: the role of a machine that a name only may mean": (C, "self.template_role(t, asked, &at).proved_if(sure)", "self.template_role(t, asked, &at)"),
    "proved: the unknown issuer of a cluster": (E, "issuers_proved: c.issuers.is_some(),", "issuers_proved: true,"),
    "proved: the issuer on a node group": (E, "// Which pods run on its nodes is not in the state.\n                    issuers_proved: false,", "issuers_proved: true,"),
    "proved: the default account of either project": (R, "add(Runs::Default(t), false);", "add(Runs::Default(t), true);"),
    "proved: each account of a project": (R, "let proved = !matches!(runs, Runs::Unknown { .. });", "let proved = true;"),
    "proved: the login of a neighbour": (L, "let sure = *sure && of_it;", "let sure = *sure && (of_it || true);"),
    # ---- the senders ----
    "sender: what runs as a role is none": (M, "        if c.roles.iter().any(|r| r.address == role.address) {", "        if false {"),
    "sender: an assumed role makes none": (M, "        parts.insert(t.part);\n        if t.sure {", "        if t.sure {\n            parts.insert(t.part);"),
    "sender: an assumed one is proved": (M, "            assumed.entry(t.part).or_default().insert(t.by.clone());", "            let _ = t.by.clone();"),
    "sender: a proved one is assumed": (M, "            assumed.remove(t.part);", "            let _ = t;"),
    "sender: the pods of a cluster are none": (M, "for issuer in c.issuers.iter().filter(|i| vouches(role, i)) {", "for issuer in c.issuers.iter().filter(|i| vouches(role, i)).take(0) {"),
    "sender: a trust that denies vouches": (M, "        .filter(allows)\n", ""),
    "sender: the host of tasks is none": (M, "if tasks.iter().any(|r| r.address == role.address) {", "if false {"),
    "sender: what has a key is none": (M, "        Login::User(a) => Some(Identity::Resource(a.clone())),", "        Login::User(a) => Some(Identity::Resource(a.clone())).filter(|_| false),"),
    "sender: a key in a secret is none": (M, "for held in o.secrets.iter().filter_map(|s| unlocks.secrets.get(s)) {", "for held in o.secrets.iter().filter_map(|s| unlocks.secrets.get(s)).take(0) {"),
    "sender: a key of a neighbour is none": (M, "let around = unlocks.given.iter().filter(|o| g.beside.contains(&o.of));", "let around = unlocks.given.iter().filter(|o| g.beside.contains(&o.of) && false);"),
    "sender: a key of a neighbour is its own": (M, "around.map(|o| (o, false))", "around.map(|o| (o, true))"),
    "sender: the groups of a user are not read": (Q, "if r.tf_type == USER {", "if false {"),
    "sender: the compute of an account is none": (M, "Runs::As(e) if *e == email => Same::Yes,", "Runs::As(e) if *e == email => Same::No,"),
    "sender: the default account of any project": (M, "Runs::Default(of) => number.map_or(Same::No, |n| in_project(of, n)),", "Runs::Default(of) => number.map_or(Same::No, |n| in_project(of, n).max(Same::Yes)),"),
    "sender: an unknown account is none": (M, "                        .min(Same::Maybe)\n", "                        .min(Same::No)\n"),
    "sender: a pool of another project is its": (M, "if pool.is_none() || gke::pool_of(pod) == *pool {", "if true {"),
    "sender: the account of a pod is none": ("pubsub.rs", "            if in_pools {", "            if in_pools && false {"),
    "sender: a grant on a project is none on its accounts": ("pubsub.rs", "Scope::Projects(ps) => home.is_some_and(|h| ps.iter().any(|p| p == h)),\n                _ => false,", "_ => false,"),
    "note: a reader that fulfils no role": (Q, "        if !by.is_empty() {\n            let by: Vec<&str> = by.into_iter().collect();", "        if false {\n            let by: Vec<&str> = by.into_iter().collect();"),
    "note: a puller that fulfils no role": ("pubsub.rs", "        if !by.is_empty() {\n            let by: Vec<&str> = by.iter()", "        if false {\n            let by: Vec<&str> = by.iter()"),
    "note: a sender by an assumed role": (M, "    for (part, (to, by)) in by_part {", "    for (part, (to, by)) in by_part.into_iter().take(0) {"),
    # ---- the networks of AWS ----
    "network: a missing subnet is none": (W, "                    missing.push((*id).to_string());\n                }\n            }\n        }\n        for g in", "                }\n            }\n        }\n        for g in"),
    "network: null is no subnet": (W, '            ([], _) => Some("the state does not give its subnets".to_string()),', "            ([], _) => None,"),
    "network: an unknown one is not on the Internet": (W, "        out.on_internet(false);\n        out.adrift = true;\n        let held", "        out.adrift = true;\n        let held"),
    "network: an unknown one is only on the Internet": (W, "            if one {\n                out.on(&s.address, false);", "            if false {\n                out.on(&s.address, false);"),
    "network: an unknown one is in any VPC": (W, "Some(of) if !vpcs.is_empty() => vpcs.contains(of),\n                _ => Place::of(s).near(at),", "_ => Place::of(s).near(at),"),
    "network: an unknown one is of any account": (W, "                _ => Place::of(s).near(at),", "                _ => true,"),
    "network: the group does not say the VPC": (W, '            vpcs.extend(g.attrs.text("vpc_id"));\n        }\n        if !open', '            let _ = g;\n        }\n        if !open'),
    "network: a subnet that the state shows is assumed": (W, "                    out.on(&s.address, true);", "                    out.on(&s.address, false);"),
    "network: a missing route table is private": (W, "                    if may_be_public(self.ids, s) {", "                    if false {"),
    "network: any route table is shown": ("registry.rs", """table.is_none_or(|t| t.attrs.is_partial("route"))""", """table.is_some_and(|t| t.attrs.is_partial("route"))"""),
    "network: what may be unseen is not": (W, "        out.unseen = vpcs.is_empty() || !vpcs.iter().all(held);", "        let _ = held;"),
    "network: a VPC that the state holds may be unseen": (W, "        out.unseen = vpcs.is_empty() || !vpcs.iter().all(held);", "        let _ = held;\n        out.unseen = true;"),
    "network: an unplaced one has no address": (W, "        out.on_internet(false);\n        out.adrift = true;\n        let held", "        out.on_internet(false);\n        let held"),
    # ---- the groups ----
    "group: a missing one admits nobody": (W, "        if !missing.is_empty() {\n            out.open();", "        if !missing.is_empty() {"),
    "group: a part of a list is all": (H, "let rest = if attrs.is_partial(key) || !attrs.has(key) {", "let rest = if !attrs.has(key) {"),
    "group: null is the default one": (H, "let rest = if attrs.is_partial(key) || !attrs.has(key) {", "let rest = if attrs.is_partial(key) || !(attrs.has(key) || attrs.is_null(key)) {"),
    "group: none is no group": (W, "        if groups.rest == Rest::Empty {\n            let all", "        if false {\n            let all"),
    "group: the default one is not known": (W, "            unsaid = of.is_empty() || defaults.len() < of.len();", "            unsaid = false;"),
    "group: an unknown one admits as those there": (W, "        out.unsaid = true;\n        out.open();", "        out.unsaid = true;"),
    "group: an unknown one is none of those there": (W, "            if let (true, Some(id)) = (one, g.id()) {", "            if let (true, Some(id)) = (false && one, g.id()) {"),
    "group: what may carry one is no source": (S, "        unsaid.extend(at.unsaid.then_some(identity));", "        let _ = identity;"),
    "group: what carries one that the state lacks is no source": (S, "carry.chain(&unsaid).cloned());\n                        notes", "carry.chain(&unsaid).take(0).cloned());\n                        notes"),
    "group: null is no template's": (W, "        if !t.attrs.has(key) || t.attrs.is_partial(key) {\n            groups.rest = Rest::Unsaid;", "        if false {\n            groups.rest = Rest::Unsaid;"),
    "group: those by name are not read": (W, "        if named || !stated(&t.attrs, names)", "        if !stated(&t.attrs, names)"),
    "group: those by name that are not given": (W, "        if named || !stated(&t.attrs, names) || t.attrs.is_partial(names) {", "        if named {"),
    "group: an interface that is there has none of its own": (W, "if !stated(card, made) || card.text(made).is_some() {", "if false {"),
    "group: those of the interfaces are not read": (W, "            groups.ids.extend(own.ids);\n            groups.rest = groups.rest.max(own.rest);", "            groups.rest = groups.rest.max(own.rest);"),
    "group: null of an interface is none": (W, "            groups.rest = groups.rest.max(own.rest);", ""),
    "template: one that the state does not hold": (C, "                        given.lacks.push(lack);\n                        nets.push(unsaid());", "                        given.lacks.push(lack);"),
    "template: a missing one has no groups": (C, "                own.add(self.launched(&lack, &at));\n                nets.push(unsaid());", "                own.add(self.launched(&lack, &at));"),
    "configuration: a missing one has no groups": (C, "                own.add(self.launched(&what, &at));\n                nets.push(unsaid());", "                own.add(self.launched(&what, &at));"),
    # ---- each kind of AWS ----
    "tasks: null is no network of its own": (H, "None if attrs.has(key) && !attrs.is_partial(key) => Block::None,", "None if attrs.has(key) || attrs.is_null(key) => Block::None,"),
    "tasks: absent is no network of its own": (H, "None if attrs.has(key) && !attrs.is_partial(key) => Block::None,", "None if !attrs.is_null(key) && !attrs.is_partial(key) => Block::None,"),
    "tasks: awsvpc is on the hosts": (W, """d.attrs.text("network_mode") == Some("awsvpc")""", "d.attrs.text(\"network_mode\") == Some(\"x\")"),
    "tasks: without hosts they are nowhere": (W, "                    _ => self.unknown_place(None, at, lack),\n                }", "                    _ => At::outside(),\n                }"),
    "definition: it runs nowhere": (W, "            \"a task definition does not say in which network a task of it runs, and no service of the state runs it\",\n        );\n        out.add(", "            \"a task definition does not say in which network a task of it runs, and no service of the state runs it\",\n        );\n        out = At::outside();\n        out.add("),
    "express: its balancer is not read": (W, "        out.behind(Guard::Stand(Stand::Open), true);\n        out.say(\n            \"ECS", "        out.say(\n            \"ECS"),
    "build: one in no VPC is attached to none": (W, "                let mut out = At::outside();\n                out.say(\"it runs outside every VPC", "                let mut out = At::outside();\n                out.internet = None;\n                out.say(\"it runs outside every VPC"),
    "build: one in a VPC is on the Internet": (W, "                no_address(&mut out);\n                out\n            }\n            Block::None => {\n                let mut out = At::outside();", "                out\n            }\n            Block::None => {\n                let mut out = At::outside();"),
    "glue: a missing connection is no network": (W, "            if !sure {\n                out.add(self.unknown_place(None, at, LACK));", "            if false {\n                out.add(self.unknown_place(None, at, LACK));"),
    "glue: absent connections are none": (W, """        if !(r.attrs.has("connections") || r.attrs.is_null("connections"))
            || r.attrs.is_partial("connections")
        {""", "        if false {"),
    "batch: only the environments that the state shows": (W, """        let mut out = self.unknown_place(
            None,
            at,
            "a job definition does""", """        let mut out = At::default();
        let _ = self.unknown_place(
            None,
            at,
            "a job definition does"""),
    "batch: an environment beside an unknown one is not read": (W, "            out.add(self.located(&subnets, &groups, None, &place).assumed());", "            let _ = (&subnets, &groups);"),
    "batch: it is in each environment for sure": (W, "            out.add(self.located(&subnets, &groups, None, &place).assumed());", "            out.add(self.located(&subnets, &groups, None, &place));"),
    "batch: one on EKS is nowhere": (W, """        if r.attrs.is_set("eks_properties") {""", """        if r.attrs.is_set("eks_properties") {
            return At::outside();
        }
        if r.attrs.is_set("eks_properties") {"""),
    "EKS: the public endpoint is off": (W, "        if public != Some(false) {", "        if false {"),
    "EKS: a null endpoint is off": (W, "        if public != Some(false) {", "        if public == Some(true) {"),
    "EKS: the endpoint lets in everybody": (W, "            if cidrs.rest == Rest::Nothing {\n                let from = cidrs.ids", "            if false {\n                let from = cidrs.ids"),
    "EKS: null ranges are none": (W, "            } else {\n                out.open();\n            }\n            let sure", "            }\n            let sure"),
    "EKS: the group of the cluster is not read": (W, "        out.add(self.cluster_group(r, at));\n        no_address", "        no_address"),
    "EKS: a cluster is not where its nodes are": (E, "                c.place.add(nodes.assumed());", "                let _ = nodes;"),
    "EKS: a cluster is proved to be where its nodes are": (E, "                c.place.add(nodes.assumed());", "                c.place.add(nodes);"),
    "EKS: the group of the cluster is on no node": (W, "            Block::None => with_cluster = true,", "            Block::None => {}"),
    "EKS: SSH is closed": (W, "            Block::Given(access) => {\n                let from", "            Block::Given(_) => {}\n            #[allow(unreachable_patterns)]\n            Block::Given(access) => {\n                let from"),
    "EKS: SSH with a key and no group is closed": (W, """                    _ => vec![From::Cidr("0.0.0.0/0")],""", "                    _ => Vec::new(),"),
    "EKS: null SSH is closed": (W, "            Block::Unsaid => {\n                out.open();\n                out.say(format!(\n                    \"the state does not say who may connect", "            Block::Unsaid => {\n                out.say(format!(\n                    \"the state does not say who may connect"),
    "EKS: the group of an unseen cluster is none there": (W, "if with_cluster && (clusters.is_empty() || clusters.iter().any(Option::is_none)) {", "if false {"),
    # ---- the rules of AWS ----
    "rule: a private range lets in no other": (S, "            self.allows.extend(others(net));", "            let _ = others(net);"),
    "rule: a private range lets in those of any VPC": (S, "        let may = |at: &At<'_>| {\n            let on = |v: &Resource|", "        let may = |at: &At<'_>| {\n            if true {\n                return true;\n            }\n            let on = |v: &Resource|"),
    "rule: a range that a subnet holds lets in others": (S, """        if subnets.any(|s| theirs(&s) && net.is_in(s.attrs.text("cidr_block"))) {""", """        if false && subnets.any(|s| theirs(&s) && net.is_in(s.attrs.text("cidr_block"))) {"""),
    "stand: open lets in nobody": (H, """            Stand::Open => ("UnknownRules", vec![Field::AllowsAll]),""", """            Stand::Open => ("UnknownRules", Vec::new()),"""),
    "stand: within lets in no unseen one": (H, "                networks.extend(unseen.iter().cloned());", "                let _ = unseen;"),
    "stand: within lets in no network": (H, "let networks = p.decls().iter().filter(outermost);", "let networks = p.decls().iter().filter(outermost).take(0);"),
    "stand: without a guard it is open": (B, "            all.insert(Identity::Stand(Stand::Shut), true);", "            all.insert(Identity::Stand(Stand::Open), true);"),
    # ---- Google Cloud ----
    "Google: a missing subnetwork is none": (NG, "            for s in &subnets {\n                out.at.on(&s.address, false);\n            }\n            out.at.adrift = true;", "            out.at.networks.clear();"),
    "Google: a missing network is none": (NG, "        if elsewhere {\n            out.at.on_internet(false);", "        if false {\n            out.at.on_internet(false);"),
    "Google: what may be unseen is not": (NG, "            out.networks.push(None);\n            out.at.unseen = true;", "            out.networks.push(None);"),
    "Google: an unknown address is none": (NG, "        } else if address != Some(false)", "        } else if address == Some(true)"),
    "Google: a machine without an address has one": (NG, "        } else if address != Some(false)", "        } else if true"),
    "Google: a network without a route is public": (NG, "            && networks.iter().any(|(n, _)| self.gcp.reaches_internet(n))\n", ""),
    "Google: a null address is none": (NG, "                (Block::None, Block::None) => kept,\n                _ => None,", "                (Block::None, Block::None) => kept,\n                (Block::Unsaid, _) => Some(false),\n                _ => None,"),
    "Google: a template without interfaces is nowhere": (NG, """        if cards.is_empty() || t.attrs.is_partial("network_interface") {""", """        if t.attrs.is_partial("network_interface") {"""),
    "Google: a missing template is nowhere": (R, "                place.add(nets.lacks_template(group));\n                lacks.push(format!(\"the template", "                let _ = &place;\n                lacks.push(format!(\"the template"),
    "Google: absent tags are none": (F, "unsaid: attrs.is_partial(key) || !(attrs.has(key) || attrs.is_null(key)),", "unsaid: attrs.is_partial(key),"),
    "Google: null tags may be any": (F, "unsaid: attrs.is_partial(key) || !(attrs.has(key) || attrs.is_null(key)),", "unsaid: attrs.is_partial(key) || !attrs.has(key),"),
    "Google: the account of a template is no target": (NG, "            Some(runs) => machine.runs(runs),", "            Some(_) => {}"),
    "Google: the tags of a group are no source": (F, "                if machines_of(at).any(sends) {", "                if false && machines_of(at).any(sends) {"),
    "Google: what may have any tag is no source": (F, "m.on(network) && (m.unsaid || !carried(m).is_empty())", "m.on(network) && !carried(m).is_empty()"),
    "Google: a rule of an unread policy is none": (F, "                if let Some(lack) = lack {\n                    settled = false;", "                if let Some(lack) = lack {"),
    "Google: every rule of its network is on it": (F, ".filter(|(rule, network)| m.on(*network) && m.targeted_by(&rule.attrs))\n                .map(|(rule, _)| *rule)", ".filter(|(_, network)| m.on(*network))\n                .map(|(rule, _)| *rule)"),
    "Google: a node has no tag of GKE's": (F, "            || self.node_of.is_some_and(of_node)\n", "            || self.node_of.is_some_and(|n| of_node(n) && false)\n"),
    "Google: a connector has no tag": (F, "            || self.connector.is_some_and(of_connector)", "            || self.connector.is_some_and(|c| of_connector(c) && false)"),
    "Google: a private range lets in no other": (F, "        may.map(|(c, _)| Identity::Resource((*c).clone())).collect()\n    };\n    let in_a_group", "        may.take(0).map(|(c, _)| Identity::Resource((*c).clone())).collect()\n    };\n    let in_a_group"),
    "job: something connects to it": (NG, "        at.guards.clear();\n        at.unsaid", "        at.unsaid"),
    "job: null is no network": (NG, "Some(Block::None) => {", "Some(Block::None | Block::Unsaid) => {"),
    "job: a missing connector is no network": (NG, "            if !sure {\n                cards.push(self.card(None, None, Some(false), r));", "            if false {\n                cards.push(self.card(None, None, Some(false), r));"),
    "job: all its traffic goes through the network": (NG, "            Some(_) => out.on_internet(true),", "            Some(_) => {}"),
    "job: null egress is all of it": (NG, "            None => out.on_internet(false),\n        }\n        self.no_inbound", "            None => {}\n        }\n        self.no_inbound"),
    "Composer: the web server is closed": (NG, "        if cidrs.is_empty() {\n            out.behind(Guard::Stand(Stand::Open), true);", "        if cidrs.is_empty() {"),
    "Composer: any address gets to the web server": (NG, "        if cidrs.is_empty() {\n            out.behind", "        if true || cidrs.is_empty() {\n            out.behind"),
    "Composer: absent is that it is detached": (NG, ".all(|k| node.is_null(k) || node.has(k));", ".all(|_| true);"),
    "Composer: the third generation is as the second": (NG, """image.is_some_and(|v| v.starts_with("composer-3"))""", """image.is_some_and(|v| v.starts_with("composer-x"))"""),
    "GKE: the public endpoint is off": (NG, "        if public != Some(false) {", "        if false {"),
    "GKE: a cluster without the block is private": (NG, "            _ if off => Some(false),\n            Block::None => Some(true),", "            _ if off => Some(false),\n            Block::None => Some(false),"),
    "GKE: a null endpoint is private": (NG, """p.flag("enable_private_endpoint").map(|private| !private),
            Block::Unsaid => None,""", """p.flag("enable_private_endpoint").map(|private| !private),
            Block::Unsaid => Some(false),"""),
    "GKE: the ranges do not let in Google Cloud's": (NG, "                (Some(from), Some(false)) => out.behind(door(from), true),", "                (Some(from), _) => out.behind(door(from), true),"),
    "GKE: null ranges are none": (NG, """            Block::Given(a) if a.has("cidr_blocks") => Some(""", "            Block::Given(a) => Some("),
    "GKE: the ranges are not read": (NG, "                (Some(from), Some(false)) => out.behind(door(from), true),", "                (Some(from), Some(false)) if from.is_empty() => {}"),
    "GKE: the endpoint by name is off": (NG, "        if by_name != Some(false) {", "        if false {"),
    "GKE: a null endpoint by name is off": (NG, "        if by_name != Some(false) {", "        if by_name == Some(true) {"),
    "GKE: nobody inside gets to the control plane": (NG, "            _ => out.behind(Guard::Stand(Stand::Within), true),\n        }\n        let off", "            _ => {}\n        }\n        let off"),
    "GKE: the nodes do not get to each other": (NG, "        if let Some(door) = door {\n            out.behind(door, true);", "        if let Some(door) = door {\n            let _ = door;"),
    "GKE: a pool that says null is as its cluster": (NG, "        .or(base.filter(|public| *public))", "        .or(base)"),
    "GKE: a pool is as its cluster": (NG, "    private\n        .map(|private| !private)\n", "    private\n        .and(base)\n"),
    "GKE: a pool of an unknown cluster is nowhere": (NG, "            return self.unknown_place(\n                n,\n", "            if n.id().is_some() {\n                return At::outside();\n            }\n            return self.unknown_place(\n                n,\n"),
    "GKE: the additional networks are not read": (NG, """net.blocks("additional_node_network_configs").into_iter();""", """net.blocks("additional_node_network_configs").into_iter().take(0);"""),
    # ---- the balancers ----
    "note: what a cluster exposes on its nodes (AWS)": (W, "        out.say(\n            \"what the services and ingresses of its cluster expose on it", "        let _ = (\n            \"what the services and ingresses of its cluster expose on it"),
    "note: what a cluster exposes on its nodes (Google)": (NG, "        out.say(\n            \"what the services and ingresses of its cluster expose on it", "        let _ = (\n            \"what the services and ingresses of its cluster expose on it"),
    "note: what a balancer sends to it (AWS)": (C, "            .push((&r.address, through_a_balancer(&joined(&all, \"and\"))));", "            .extend(None::<(&Address, String)>);"),
    "note: what a balancer sends to it (Google)": (R, "        if !all.is_empty() {\n            self.say(r, through", "        if false {\n            self.say(r, through"),
    # ---- drift ----
    "drift: the Internet that the state proves may go": (H, "            p.compare_internet(r);", "            let _ = r;"),
    "drift: the Internet that is assumed has to stay": (H, "        if at.internet != Some(false) {", "        if true {"),
    "drift: a known subnetwork may go (Google)": (NG, "out.at.on(&subnet.address, true);", "out.at.on(&subnet.address, false);"),
    "drift: a subnetwork that is assumed has to stay (Google)": (NG, "                        out.at.on(&s.address, false);\n                    }", "                        out.at.on(&s.address, true);\n                    }"),
    "drift: a rule by tags that are not given has to stay (Google)": (F, "*sure && !m.unsaid", "*sure"),
    "drift: a rule by its tags may go (Google)": (F, "*sure && !m.unsaid", "*sure && m.unsaid"),
    "drift: unknown rules have to stay (Google)": (F, "own.push((stand, false));", "own.push((stand, true));"),
    "drift: an assumed network has to stay": (DR, "                let kept = |a: &Address| !may_go.contains(a) || found.attaches.contains(a);", "                let kept = |a: &Address| !may_go.contains(a) || found.attaches.contains(a) || true;"),
    "drift: a proved network may go": (DR, "                let kept = |a: &Address| !may_go.contains(a) || found.attaches.contains(a);", "                let kept = |a: &Address| found.attaches.contains(a);"),
    "drift: a model may leave every network": (DR, "            if found.placed {", "            if true {"),
    "drift: an assumed guard has to stay": (DR, "        own.retain(|k| !may_go.contains(k) || theirs.contains(k));", "        own.retain(|k| !may_go.contains(k) || theirs.contains(k) || true);"),
    "drift: a proved guard may go": (DR, "        own.retain(|k| !may_go.contains(k) || theirs.contains(k));", "        own.retain(|k| may_go.contains(k) && theirs.contains(k) || theirs.contains(k));"),
    "drift: a model may leave every guard": (DR, "        if theirs.is_empty() {\n            return;\n        }\n        // Rules", "        // Rules"),
    "drift: a guard by hand is a difference under unknown rules": (DR, "        if may_go.iter().any(|g| matches!(g, Identity::Stand(_))) {", "        if false {"),
    "drift: a guard by hand is none": (DR, "        if may_go.iter().any(|g| matches!(g, Identity::Stand(_))) {", "        if true {"),
    "drift: an assumed sender has to stay": (DR, "            if runs_as(part).is_none_or(|sets| !by.any(|k| sets.contains(&k))) {", "            if false && runs_as(part).is_none_or(|sets| !by.any(|k| sets.contains(&k))) {"),
    "drift: a sender may go beside its role": (DR, "            if runs_as(part).is_none_or(|sets| !by.any(|k| sets.contains(&k))) {", "            if runs_as(part).is_none_or(|sets| !by.any(|k| sets.contains(&k)) || true) {"),
}
TB, PM = "../permissions/table.rs", "../permissions/mod.rs"
FIELD = {
    "what takes the code of a source is not asked": (PM, "            ways.push(self.perm(k, s, Action::Write, Object::Component(x.write)));", "            ways.push(self.perm(k, s, Action::Write, Object::Component(x.compute)));"),
    "a write of a source decides no set": (TB, "                    .map(|x| (Action::Write, Object::Component(x.write))),", "                    .map(|x| (Action::Write, Object::Component(x.compute))),"),
    "a source whose policy is rewritten is not asked again": (PM, "any(|x| reopened(x.write))", "any(|x| reopened(x.compute))"),
    "a principal outside writes no source": (PM, "also.extend(self.outside(k, Action::Write, x.write));", "also.extend(self.outside(k, Action::Write, x.compute));"),
    "the chain names no source": (PM, "                    let obj = Object::Component(x.write);", "                    let obj = Object::Component(x.compute);"),
    "a write goes one step": ("../model.rs", "            match out.get(next) {\n                Some(&(source, _)) => at = source,", "            match out.get(next).filter(|_| false) {\n                Some(&(source, _)) => at = source,"),
    "the goal asks for no source": (PM, "Action::Write => out.extend(self.m.code_of(c)),", "Action::Write => {}"),
    "a delete of a source deletes what runs it": (PM, "            Action::Delete => out.extend(self.m.keys_of(c)),", "            Action::Delete => {\n                out.extend(self.m.keys_of(c));\n                out.extend(self.m.code_of(c));\n            }"),
    "a store that only codeFrom names is an orphan": ("../check.rs", '                .chain(c.code_from.clone())\n', ''),
}
CO, IM, GI, GB, GG, RP, SE, BL, DR2, IR, OF = "code.rs", "images.rs", "given.rs", "given/builds.rs", "given/google.rs", "iam_gcp/repositories.rs", "secrets.rs", "build.rs", "drift.rs", "iam_aws/resource.rs", "given/aws.rs"
CP, BN = "copies.rs", "bucket_names.rs"
CODE_OF = {
    # ---- the names of objects and buckets ----
    "a version of an object is replaced": (CO, "            Some(Object::Bucket { pinned: true, .. }) => {}\n            Some(Object::Bucket { cloud, name, .. }) => self.bucket(cloud, name, r),", "            Some(Object::Bucket { cloud, name, .. }) => self.bucket(cloud, name, r),"),
    "an object by a URL is never pinned": (CO, 'let pinned = asked(text, "versionId").is_some_and(|v| !v.is_empty());', "let pinned = false;"),
    "every object is pinned": (CO, 'let pinned = asked(text, "versionId").is_some_and(|v| !v.is_empty());', "let pinned = true;"),
    "a generation is no pin": (CO, "generation.is_some_and(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()));", "generation.is_some_and(|g| g.is_empty());"),
    "a URL with the bucket in its path is not read": (CO, """            let first = path.split('/').next().filter(|s| !s.is_empty())?;
            Some(s3(first, pinned))""", """            let first = path.split('/').next().filter(|s| s.is_empty())?;
            Some(s3(first, pinned))"""),
    "a URL of Cloud Storage is not read": (CO, "google_url(text, host, path_only).or_else(|| s3_url(text, host, path_only))", "s3_url(text, host, path_only)"),
    "an access point is a bucket": (CO, "            Some(bucket) => self.bucket(Cloud::Aws, bucket, r),", "            Some(_) => self.bucket(Cloud::Aws, name.trim_end_matches(\"-s3alias\"), r),"),
    "a name that a run fills in names nothing": (CO, """            None if is_made_up(text) => {
                self.open.insert(format!("the name of {}", r.what));
            }""", "            None if is_made_up(text) => {}"),
    "a bucket whose name the state does not give is none": (CO, """            if name.starts_with(front) {
                Is::Maybe""", """            if name.starts_with(front) {
                Is::No"""),
    "a bucket outside the state has no note": (CO, """        if !sure {
            let rest = match found.is_empty() {""", """        if false {
            let rest = match found.is_empty() {"""),
    "a bucket of a part of the name is the one": (CO, "            !text[..at].ends_with(is_part) && !end.starts_with(is_part)", "            !text[..at].ends_with(is_part)"),
    "a script names no bucket": (CO, "                if name.is_some_and(|n| has_word(text, n)) {", "                if name.is_some_and(|n| n.is_empty() && has_word(text, n)) {"),
    "a script names no image": (CO, "        for image in named {", "        for image in named.into_iter().take(0) {"),
    "a bucket that a script fills in is none": (CO, """                    self.open
                        .insert(format!("the bucket that {} names", r.what));""", ""),
    "a variable of a script is not read": (CO, "        let text = &expanded(text);", "        let text = &text.to_string();"),
    "a value of a variable is read once": (CO, "    for _ in 0..4 {", "    for _ in 0..1 {"),
    "a variable with two values has the first": (CO, "*old = old.filter(|o| Some(*o) == value)", "*old = old.filter(|_| true)"),
    "what depends on something gives a variable its value": (CO, "        return Some(false);\n    }\n    let word", "        return Some(true);\n    }\n    let word"),
    "an option gives a variable its value": (CO, "    starts.then_some(true)", "    (starts || true).then_some(true)"),
    "what a command prints is a value": (CO, "!value.contains(['`', '\\n'])", "!value.contains('\\n')"),
    "an image that a script starts by a variable is none": (CO, "        for image in started(text) {", "        for image in started(text).into_iter().take(0) {"),
    "the value of an option is the image": (CO, "            if WITH_A_VALUE.contains(&word) {", "            if false {"),
    # ---- what a service copies into a bucket (P51h) ----
    "a bucket is filled from none": (CO, "    out.extend(copies.code);\n", ""),
    "a rule that is off replicates": (CP, 'Some("Disabled") => {}', 'Some("x") => {}'),
    "a rule whose status is not given is off": (CP, 'status => add(end(to), status == Some("Enabled")),', 'status if status.is_some() => add(end(to), status == Some("Enabled")),\n                _ => {}'),
    "rules that are not given are none": (CP, "            add(End::Any(Cloud::Aws), false);\n", "            let _ = &mut add;\n"),
    "the rules in the bucket itself are not read": (CP, 'for c in b.attrs.blocks("replication_configuration") {', 'for c in b.attrs.blocks("x") {'),
    "a copy from outside has no note": (CP, "            if !sources.iter().any(|(_, was)| *was == Is::Yes) {", "            if false {"),
    "no copy is proved": (CP, "let sure = c.on && is == Is::Yes && *was == Is::Yes;", "let sure = false && c.on && is == Is::Yes && *was == Is::Yes;"),
    "each copy is proved": (CP, "let sure = c.on && is == Is::Yes && *was == Is::Yes;", "let sure = c.on || is == Is::Yes || *was == Is::Yes;"),
    "a task copies nothing": (CP, "    all.extend(tasks(ids));\n", ""),
    "a job copies nothing": (CP, "    all.extend(jobs(ids));\n", ""),
    "a task goes the other way": (CP, """            from: end("source_location_arn"),
            to: end("destination_location_arn"),""", """            from: end("destination_location_arn"),
            to: end("source_location_arn"),"""),
    "a location that is not in the state is no bucket": (CP, "    let Some(r) = found else {\n        return End::Any(Cloud::Aws);", '    let Some(r) = found else {\n        return End::Outside("x".into());'),
    "a location without its bucket is no bucket": (CP, "            None => End::Any(Cloud::Aws),\n        },\n        \"aws_datasync_location_object", '            None => End::Outside("x".into()),\n        },\n        \"aws_datasync_location_object'),
    "an access point that is not known is no bucket": (CP, "            None => End::Any(Cloud::Aws),\n        },\n    })", '            None => End::Outside("x".into()),\n        },\n    })'),
    "a store with the interface of S3 is never S3": (CP, "    bucket_of(ids, &format!(\"https://{bare}/{bucket}/x\"))\n", "    None\n"),
    "a store with no host is no bucket": (CP, "        return End::Any(Cloud::Aws);\n    };\n    let bare", '        return End::Outside("x".into());\n    };\n    let bare'),
    "a job that is off runs": (CP, 'matches!(status, Some("DISABLED" | "DELETED"))', 'matches!(status, Some("DELETED"))'),
    "a job that is deleted runs": (CP, 'matches!(status, Some("DISABLED" | "DELETED"))', 'matches!(status, Some("DISABLED"))'),
    "a job that goes on is not read": (CP, 'let specs = ["transfer_spec", "replication_spec"];', 'let specs = ["transfer_spec"];'),
    "a job without its settings copies nothing": (CP, "        if specs.is_empty() {", "        if false {"),
    "a sink that is no bucket is one": (CP, 'if to.is_empty() && spec.is_set("posix_data_sink") {', "if false {"),
    "a job without a source has none": (CP, "    if out.is_empty() {\n        out.push(End::Any(Cloud::Google));\n    }\n", ""),
    "a job copies no bucket of S3": (CP, 'spec.blocks("aws_s3_data_source")', 'spec.blocks("x")'),
    "the writer of a list names no file": (CP, "        out.extend(list.and_then(|l| bucket_of(ids, l)));\n", ""),
    "a list is shown whole": (CP, "names\", code::shown(l))", "names\", l)"),
    "who may change a task has no note": (CP, "            if let Some(by) = &c.by {", "            if let (Some(by), false) = (&c.by, true) {"),
    "what fills a bucket of Google is not compared": (DR2, 'matches!(kind, Some("aws_s3_bucket" | "google_storage_bucket"))', 'matches!(kind, Some("aws_s3_bucket"))'),
    # ---- the name of a bucket that is deleted (P51h) ----
    "S3: no name is taken": (A, '    way("s3:DeleteBucket", Write, Bucket, &["bucket"], Inference),\n', ""),
    "Google: no name is taken": (G, "        DELETE_BUCKET,\n        Deed::Write,", "        DELETE_BUCKET,\n        Deed::Delete,"),
    "S3: the name of any bucket is taken": (BN, "named.contains(&b.address) && !is_regional(b)", "!is_regional(b)"),
    "Google: the name of any bucket is taken": (G, "self.p.is_named_for_code(&r.address)", "true"),
    "a name of the account is free": (BN, "named.contains(&b.address) && !is_regional(b)", "named.contains(&b.address)"),
    "a setting of the namespace is not read": (BN, 'b.attrs.text("bucket_namespace") == Some("account-regional")', "false"),
    "each name with that end is of an account": (BN, "digits == 12", "digits != 13"),
    "a domain is free": (BN, "is_some_and(|n| n.contains('.'))", "is_some_and(|n| n.contains('/'))"),
    "S3: nothing has to empty the bucket": (BN, "        Empties::Itself => way(Vec::new()),\n        Empties::Caller { versions } => {", "        Empties::Itself => way(Vec::new()),\n        Empties::Caller { versions } => {\n            way(Vec::new());"),
    "S3: a mark empties a bucket with versions": (BN, "            if !versions {", "            if !versions || true {"),
    "S3: no deletion of an object empties it": (BN, "            if !versions {", "            if !versions && false {"),
    "S3: no deletion of a version empties it": (BN, '            way(vec![("s3:DeleteObjectVersion", objects)]);\n', "            let _ = objects;\n"),
    "S3: no new rule empties it": (BN, '            way(vec![("s3:PutLifecycleConfiguration", arn.to_string())]);\n', ""),
    "S3: an object is on the ARN of the bucket": (BN, 'let objects = format!("{arn}/?*");', "let objects = arn.to_string();"),
    "S3: a rule that is off empties it": (BN, 'r.text("status") != Some("Disabled")', 'r.text("status") != Some("x")'),
    "S3: rules that are not given are none": (BN, "lives.iter().any(unread) ||", "false && lives.iter().any(unread) ||"),
    "S3: no rule empties it": (BN, "rules.iter().any(|r| expires(r))", "false"),
    "S3: a rule empties a bucket with versions": (BN, "(!versions && rules", "(rules"),
    "S3: a rule for the old versions is not read": (BN, "versions = keeps && !removes_old", "versions = keeps"),
    "S3: a rule for the marks empties it": (BN, 'e.flag("expired_object_delete_marker") != Some(true)', "true"),
    "S3: a bucket keeps no version": (BN, "let keeps = apart ||", "let keeps = false && apart ||"),
    "Google: no rule empties it": (BN, "b.attrs.is_partial(key) || b.attrs.blocks(key).into_iter().any(deletes)", "false"),
    "Google: each rule empties it": (BN, 'matches!(a.text("type"), None | Some("Delete"))', "true"),
    "Google: nothing has to empty the bucket": (G, "Some(Empties::Itself) => Need::Nothing,\n                    _ => Need::Beside(&EMPTY_BUCKET),", "Some(Empties::Itself) => Need::Nothing,\n                    _ => Need::Nothing,"),
    "Google: no change of the bucket empties it": (G, '["storage.objects.delete", "storage.buckets.update"]', '["storage.objects.delete", "storage.objects.delete"]'),
    "a bucket that is copied into the code is not named": (CO, "    copies.name(&mut named);\n", ""),
    "the name of a bucket that its own rule copies is taken": (CP, "                    if *by_name {", "                    if *by_name || true {"),
    "a bucket of code has no note on its name": (CO, "for (bucket, note) in bucket_names::notes(ids, &named) {", "for (bucket, note) in bucket_names::notes(ids, &named).into_iter().take(0) {"),
    "a model may fill a bucket from nothing else": (DR2, "                state.runs && *resource", "                *resource"),
    "what the state does not give is no bucket": (CO, "        for b in buckets.iter().filter(|_| !self.open.is_empty()) {", "        for b in buckets.iter().filter(|_| false) {"),
    "what the state does not give is no repository": (CO, "        for r in repositories.iter().filter(|_| !self.open_images.is_empty()) {", "        for r in repositories.iter().filter(|_| false) {"),
    "an image that is not known has a tag that is": (CO, """            self.code.from.entry(r.address.clone()).or_default();
            self.used.entry(r.address.clone()).or_default().insert(None);""", """            self.code.from.entry(r.address.clone()).or_default();
            self.used.entry(r.address.clone()).or_default().insert(Some("v1".into()));"""),
    "what runs in a cluster is no image of the state": (CO, "    if refs.any_image {", "    if false {"),
    "a cluster has no note on the images outside the state": (CO, "        f.notes.insert(\n", "        let _ = (\n"),
    "an image outside the state has no note": (CO, "        if !outside.is_empty() {", "        if false {"),
    "an assumed source has no note": (CO, "        for (why, sources) in by_why {", "        for (why, sources) in by_why.into_iter().take(0) {"),
    "an assumed source is proved": (CO, "        *self.code.from.entry(source.clone()).or_default() |= sure;", "        *self.code.from.entry(source.clone()).or_default() |= true || sure;"),
    # ---- the attributes ----
    "a null has no note": (SE, '            .filter(|(_, code)| some || (*code && source));', '            .filter(|(_, code)| some && (*code || source));'),
    "an attribute that is left out is not set": (GI, "            Form::Absent | Form::Partial => self.lack_code(what),\n            Form::Is(_) => {}", "            Form::Absent | Form::Partial | Form::Is(_) => {}"),
    "a container without an image has none": (GI, "if is_container && named.is_none_or(|t| t.trim().is_empty() || is_masked(t)) {", "if is_container && named.is_some_and(|t| t.trim().is_empty() || is_masked(t)) {"),
    "a masked image is one": (GI, "if is_container && named.is_none_or(|t| t.trim().is_empty() || is_masked(t)) {", "if is_container && named.is_none_or(|t| t.trim().is_empty()) {"),
    "a file of the log router that a run fills in is in the image": (GI, "if !v.as_str().is_some_and(|t| t.starts_with('/')) {", "if v.as_str().is_some_and(|t| t.starts_with(\"arn:\")) {"),
    "a volume of Cloud Run is no source": (GI, 'if self.google && same_key(k, "gcs") {', 'if !self.google && same_key(k, "gcs") {'),
    "properties of a connection that are left out are none": (OF, '            to.code_form(a, "connection_properties", &what("properties"));\n', ''),
    "a function takes its code at each start": (OF, '        reading.runs = ![FUNCTION, ', '        reading.runs = !['),
    "a job of Batch without a property has all": (OF, """    if !some {
        to.lack_code(&what);""", """    if !some {
        let _ = &what;"""),
    "a URL of a template is not read": (OF, """                Form::Is(Attr::Text(t)) => to.object(Some(t), &what("template"), true),""", """                Form::Is(Attr::Text(t)) => drop(t),"""),
    "a parameter that names a machine image has no note": (OF, 'a.text("image_id").filter(|i| i.starts_with("resolve:"))', 'a.text("image_id").filter(|i| i.starts_with("x:"))'),
    "a source of S3 is not read": (GB, """            l => to.bucket(l, what, true),
        },""", """            l => drop(l),
        },"""),
    "the version of a source is that of a branch": (GB, '        Some("S3") if version.is_some() => {}\n', ""),
    "a project without a source has none": (GB, 'if !is_whole_list(&r.attrs, key) || (key == "source" && r.attrs.blocks(key).is_empty()) {', "if false {"),
    "a build specification by its ARN is a path": (GB, "if object_like(t.trim()) || t.starts_with", "if t.starts_with"),
    "a cache is not read": (GB, """                Some(l) => to.bucket(Some(l), &what, false),
                None if""", """                Some(_) => {}
                None if"""),
    "the script of a job is not read": (GB, '        to.object(c.text("script_location"), &what, true);', "        let _ = c;"),
    "a list of files is one file": (GB, "        for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {", "        for part in [text.trim()] {"),
    "the arguments of a job are not read": (GB, "                arguments(to, &map, what);", "                let _ = &map;"),
    "a driver is not read": (GB, '    for key in ["JDBC_DRIVER_JAR_URI", "CONNECTOR_URL"] {', '    for key in ["CONNECTOR_URL"] {'),
    "a pipeline feeds no build": (GB, "        fed = true;\n", "        fed = true;\n        continue;\n"),
    "a pipeline has no source": (GB, "            pipeline_source(to, p, a);", "            let _ = a;"),
    "a source of a pipeline is no image": (GB, 'if action.text("provider") == Some("ECR") {', 'if action.text("provider") == Some("x") {'),
    "a start changes nothing": (GB, "            override_of(to, map, &what);", "            let _ = map;"),
    "a start is of any service": (GB, "                arn.contains(service).then(|| is_named(arn, names))", "                (!service.is_empty()).then(|| is_named(arn, names))"),
    "a start names no image": (GB, 'same_key(key, "ImageOverride")', 'same_key(key, "x")'),
    "the prefix of the DAGs is not read": (GG, "        (Some(p), _) => to.object(Some(p), what, true),", "        (Some(_), _) => {}"),
    "the bucket of an environment is not read": (GG, """        (None, Some(b)) => to.bucket(Some(b.strip_prefix("gs://").unwrap_or(b)), what, true),""", "        (None, Some(_)) => {}"),
    "an environment without a bucket has none": (GG, "        (None, None) => to.lack_code(what),", "        (None, None) => {}"),
    "the URL of a script is not read": (GG, '    if key.ends_with("script-url") {', '    if key.ends_with("script-x") {'),
    "the source of a service is not read": (GG, "                    Form::Is(Attr::Text(t)) => to.object(Some(t), &source, true),", "                    Form::Is(Attr::Text(t)) => drop(t),"),
    "a declaration of a container has no image": (GG, 'if let Some(t) = value.filter(|_| key.contains("container-declaration")) {', "if let Some(t) = value.filter(|_| false) {"),
    "a family of images has no note": (GG, "                to.machine_image(image.rsplit_once(\"projects/\").map_or(image, |(_, i)| i));", "                let _ = image;"),
    # ---- the references to images ----
    "a digest is a tag": (IM, "        return Read::Pinned;\n    }\n    let (front, last)", "        let _ = d;\n    }\n    let (front, last)"),
    "no tag is any tag": (IM, '.map_or((last, "latest"), |(l, t)| (l, t));', '.map_or((last, "$"), |(l, t)| (l, t));'),
    "the dual-stack host is another registry": (IM, '".dkr.ecr-fips.", ".dkr-ecr.", ".dkr-ecr-fips."]', '".dkr.ecr-fips."]'),
    "a repository of another Region is the one": (IM, "        part(self.registry, other.registry).min(part(self.region, other.region))", "        part(self.registry, other.registry)"),
    "a repository of another account is the one": (IM, "        part(self.registry, other.registry).min(part(self.region, other.region))", "        part(self.region, other.region)"),
    "a repository whose place the state hides is none": (IM, "all.filter(|(_, s)| *s != Same::No).collect();", "all.filter(|(_, s)| *s == Same::Yes).collect();"),
    "gcr.io is in the first location": (IM, '"gcr.io" | "us.gcr.io" => Some("us"),', '"gcr.io" | "us.gcr.io" => Some("europe"),'),
    "gcr.io is outside": (IM, "    if let Some(location) = location_of_gcr(&lower) {", "    if let Some(location) = location_of_gcr(&lower).filter(|_| false) {"),
    "a repository of packages holds images": (IM, "    format.is_none_or(|f| f.eq_ignore_ascii_case(\"docker\"))", "    format.is_none_or(|f| !f.is_empty())"),
    "a cache is not followed": (IM, "            self.cached(ids, image, &asked, sure, far);", "            let _ = far;"),
    "a cache whose prefix is not known is another": (IM, "                None => any.collect(),", "                None => any.take(0).collect(),"),
    "a cache is of any prefix": (IM, "let rest = name.strip_prefix(p).and_then(|r| r.strip_prefix('/'));", "let rest = name.strip_prefix(p).and_then(|r| r.strip_prefix('/')).or(name.split_once('/').map(|x| x.1));"),
    "a replica is not followed": (IM, "        self.replicated(ids, image, &asked, sure && !fixed);", "        let _ = fixed;"),
    "a replica of any prefix": (IM, "                if !filters.is_empty() && !filters.iter().any(mine) {", "                if !filters.is_empty() && !filters.iter().any(|f| f.has(\"filter\") || mine(f)) {"),
    "a replication that is not known is none": (IM, "                nears.push(Same::Maybe);\n            }\n", "                nears.push(Same::No);\n            }\n"),
    "a replica onto an immutable tag is proved": (IM, "        self.replicated(ids, image, &asked, sure && !fixed);", "        self.replicated(ids, image, &asked, sure);"),
    "an upstream is not followed": (IM, "                        self.follow(ids, &up, sure, far + 1);\n                    }\n                    None => self.unknown = true,", "                        let _ = &up;\n                    }\n                    None => self.unknown = true,"),
    "a repository whose kind is left out is a standard one": (IM, "    if mode.is_empty() && VIRTUAL_OR_REMOTE", "    if false && VIRTUAL_OR_REMOTE"),
    "an upstream that the state hides is none": (IM, "                    None => self.unknown = true,", "                    None => {}"),
    # ---- what replaces an image ----
    "a tag of an immutable repository moves": (IM, '        Some("IMMUTABLE") => false,', '        Some("IMMUTABLE") => true,'),
    "a filter of an immutable repository is not read": (IM, "            filters.is_empty() || !whole || tag.is_none() || named()", "            filters.is_empty() || !whole"),
    "each tag is out of the setting": (IM, "            filters.is_empty() || !whole || tag.is_none() || named()", "            true"),
    "a filter of a mutable repository is not read": (IM, '        Some("MUTABLE_WITH_EXCLUSION") => !named(),', '        Some("MUTABLE_WITH_EXCLUSION") => true,'),
    "a mutable repository with a filter is immutable": (IM, '        Some("MUTABLE_WITH_EXCLUSION") => !named(),', '        Some("MUTABLE_WITH_EXCLUSION") => false,'),
    "a setting that the state hides is immutable": (IM, "        Some(\"MUTABLE_WITH_EXCLUSION\") => !named(),\n        _ => true,", "        Some(\"MUTABLE_WITH_EXCLUSION\") => !named(),\n        None => false,\n        _ => true,"),
    "a delete frees no tag": (IM, 'way("ecr:PutImage", &arn, vec!["ecr:BatchDeleteImage"]);', ""),
    "the setting is for good": (IM, 'way("ecr:PutImage", &arn, vec!["ecr:PutImageTagMutability"]);', ""),
    "a lifecycle frees no tag": (IM, 'way("ecr:PutImage", &arn, vec!["ecr:PutLifecyclePolicy"]);', ""),
    "a lifecycle policy of the state frees no tag": (IM, "    if expires(ids, r) {\n        return true;\n    }\n", ""),
    "a lifecycle policy frees a tag of each repository": (IM, ".filter(|p| r.tf_type == ECR && is_policy_of(p, r))", ".filter(|_| r.tf_type == ECR)"),
    "an image that is archived is deleted": (IM, 'text("action", "type") != Some("transition")', 'text("action", "type") != Some("x")'),
    "an image without a tag has one": (IM, 'text("selection", "tagStatus") != Some("untagged")', 'text("selection", "tagStatus") != Some("x")'),
    "a lifecycle policy that is not known deletes nothing": (IM, "rules.is_none_or(|l| l.iter().any(deletes))", "rules.is_some_and(|l| l.iter().any(deletes))"),
    "a repository that is deleted is not made again": (IM, """            vec!["ecr:DeleteRepository", "ecr:CreateRepository"],""", """            vec!["ecr:DeleteRepository", "ecr:CreateRepository", "ecr:PutImageTagMutability"],"""),
    "a repository that is deleted is there": (IM, """            vec!["ecr:DeleteRepository", "ecr:CreateRepository"],""", """            vec!["ecr:DeleteRepository"],"""),
    "a tag of Google is always free": (IM, '!docker.any(|d| d.flag("immutable_tags") == Some(true))', '!docker.any(|d| d.flag("immutable_tags") == Some(true) && d.has("x"))'),
    "a tag of Google is never free": (RP, "        _ => Need::Beside(&FIXES),", "        _ => Need::Beside(&[]),"),
    "a new tag of Google moves": (RP, '        "artifactregistry.tags.create" if opens => Need::Beside(&FREES),\n', ""),
    "a push goes through a virtual repository": (RP, "        (_, Deed::Write) => images::takes_pushes(r),", "        (_, Deed::Write) => true,"),
    "the upstreams are for good": (RP, "        (UPDATE, Deed::Write) => r.attrs.text(\"mode\").is_none() || !images::takes_pushes(r),", "        (UPDATE, Deed::Write) => r.attrs.text(\"x\").is_some(),"),
    # ---- the policies ----
    "a repository without its ARN has none": (SE, ' || r.tf_type == images::ECR)', ' && r.tf_type != images::ECR)'),
    "the policy of a registry is on no repository": (IM, "    on.is(&Private::of(r)) != Same::No\n", "    p.tf_type != \"aws_ecr_registry_policy\" && on.is(&Private::of(r)) != Same::No\n"),
    "the policy of a repository is on each": (IM, '        name: named.filter(|_| p.tf_type != "aws_ecr_registry_policy"),', '        name: named.filter(|_| p.tf_type == "x"),'),
    "a second action needs one account": (I, "        if crosses && !self.unknown_policy.contains(x.address) {", "        if false {"),
    "no second action across accounts": (I, "                true => own.collect(),", "                true => Vec::new(),"),
    "a second action of any principal": (I, "            if !whole {\n", "            if true {\n"),
    # ---- the model and drift ----
    "a proven source may go": (DR2, '*proven && !found.contains_key(k);', '*proven && false && !found.contains_key(k);'),
    "an assumed source has to stay": (DR2, "*proven && !found.contains_key(k);", "(*proven || !found.contains_key(k)) && !found.contains_key(k);"),
    "another source of the state may be added": (DR2, "*resource && !expected.contains_key(k)\n", "*resource && false && !expected.contains_key(k)\n"),
    "a source that is written by hand has to go": (DR2, "*resource && !expected.contains_key(k)\n", "(*resource || !expected.contains_key(k)) && !expected.contains_key(k)\n"),
}
CANARY = {
    "a note has a value": (VA, '"it is given the {kind} {text}, which is not in the state; what that holds is not read"', '"it is given the {kind} {text}, which is not in the state; what that holds is not read{:?}", parameters.values().collect::<Vec<_>>()'),
    "a note has the length of a text": (V, 'self.lack(format!("{what} is no Base64"));', 'self.lack(format!("{what} is no Base64: {}", text.len()));'),
    "a note has the text that is no JSON": (V, 'self.lack_all(format!("{what} is no JSON"));', 'self.lack_all(format!("{what} is no JSON: {t}"));'),
}
ROW = re.compile(r'^ +\(\s*"([^"]+)",\s*Deed::(\w+),\s*Kind::(\w+),\s*(?:true|false),?\s*(?:Source::\w+,\s*)?\),\n', re.M)
READ_ROWS = 41 + 4 + 27
OF_P51C = ("Group", "Machines", "ProjectMachines", "Attached", "Job", "Composer")


def mutants():
    """Each mistake by its name, with its family."""
    out = {k: (*x, "aws") for k, x in MISTAKES.items()}
    out |= {f"EKS: {k}": (*x, "eks") for k, x in EKS.items()}
    out |= {f"Google: {k}": (*x, "google") for k, x in GOOGLE.items()}
    text = open(os.path.join(ROOT, CODE, G)).read()
    for m in ROW.finditer(text):
        if m[3] in OF_P51C or m[1] == "run.services.setIamPolicy":
            # The array of the rows has a length.
            out[f"Google row: {m[1]} {m[2]} {m[3]}"] = (G, m[0], m[0].replace(m[1], "x.y.z"), "google")
    out |= {f"GKE: {k}": (*x, "gke") for k, x in GKE.items()}
    # Each array has a length.
    for m in re.finditer(r'^    \(\s*"((?:container|compute)\.[\w.]+)",(.*?)\),\n', open(os.path.join(ROOT, CODE, X)).read(), re.M | re.S):
        out[f"GKE row: {m[1]} {' '.join(m[2].split())}"] = (X, m[0], m[0].replace(m[1], "x.y.z"), "gke")
    out |= {f"Given: {k}": (*x, "given") for k, x in GIVEN.items()}
    out |= {f"Canary: {k}": (*x, "canary") for k, x in CANARY.items()}
    out |= {f"Net: {k}": (*x, "net") for k, x in NET.items()}
    out |= {f"Field: {k}": (*x, "field") for k, x in FIELD.items()}
    out |= {f"Code: {k}": (*x, "code") for k, x in CODE_OF.items()}
    for m in re.finditer(r'^    \(\s*("artifactregistry[\w.]+"|UPLOAD|UPDATE|DELETE),\s*Deed::(\w+),\s*\w+,?\s*\),\n', open(os.path.join(ROOT, CODE, RP)).read(), re.M):
        out[f"Image row: {m[1]} {m[2]}"] = (RP, m[0], m[0].replace(m[1], '"x.y.z"'), "code")
    for m in re.finditer(r'^    \(\s*"([\w.]+)",\s*Kind::(\w+),\s*(?:Inference|Page),?\s*\),\n', open(os.path.join(ROOT, CODE, RD)).read(), re.M):
        out[f"Read row: {m[1]} {m[2]}"] = (RD, m[0], m[0].replace(m[1], "x.y.z"), "given")
    text = open(os.path.join(ROOT, CODE, A)).read()
    for m in re.finditer(r'^    row\("([^"]+)", Read, (Function|Instance), \w+\),\n', text, re.M):
        out[f"Read row: {m[1]} {m[2]}"] = (A, m[0], "", "given")
    for m in re.finditer(r'^    way\(\s*"([^"]+)",\s*(\w+),\s*(\w+),.*?\),\n', text, re.M | re.S):
        if m[3] == "Repository":
            out[f"Image row: {m[1]} {m[2]}"] = (A, m[0], "", "code")
            continue
        if m[2] == "Read":
            out[f"Read row: {m[1]} {m[3]}"] = (A, m[0], "", "given")
            continue
        eks = m[3] in ("Eks", "Nodegroup")
        out[f"{'EKS ' if eks else ''}row: {m[1]} {m[2]} {m[3]}"] = (A, m[0], "", "eks" if eks else "aws")
    for m in re.finditer(r'^    row\(\s*"(ecr[\w-]*:\w+)",\s*(\w+),\s*RepositoryPolicy,\s*\w+,?\s*\),\n', text, re.M):
        out[f"Image row: {m[1]} {m[2]} policy"] = (A, m[0], "", "code")
    for front, want in (("Image row", 14 + 16 + 6), ("Google row", 17), ("EKS row", 49), ("GKE row", 76), ("Read row", READ_ROWS)):
        rows = sum(k.startswith(front) for k in out)
        if rows != want:
            sys.exit(f"mutants.py: {rows} rows of {front}, not {want}")
    return out


# A mistake is built for one short run.
FAST = {**os.environ, "FIRST": "1", "CARGO_PROFILE_RELEASE_INCREMENTAL": "true", "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}


def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=FAST, **kw)


def seen(name, file, code, mistake, family, dst):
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
    script, count, tests = FAMILIES[family]

    def states(count):
        """What the random check of the family says over `count` states."""
        out = run(sys.executable, os.path.join(here, script), b, count, "77")
        if f" {count} states (" not in out.stdout:
            sys.exit(f"mutants.py: {name}: {script} did not run\n{out.stdout[-500:]}{out.stderr[-1500:]}")
        if not out.returncode:
            return []
        wrong = any("false met" in x for x in out.stdout.splitlines())
        return [script + " (" + ("a wrong met" if wrong else "too wide or too narrow") + ")"]

    def fixed():
        """What checks.py and the CLI tests say."""
        if run(sys.executable, os.path.join(here, "checks.py"), b).returncode:
            return ["checks.py"]
        test = run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", *[x for t in tests for x in ("--test", t)])
        failed = re.findall(r"^test (\w+) \.\.\. FAILED|^    (\w+)$", test.stdout, re.M)
        if test.returncode and not failed:
            sys.exit(f"mutants.py: {name}: the tests did not run\n{test.stderr[-1500:]}")
        return ["the CLI tests: " + ", ".join(sorted({a or b for a, b in failed})[:2])] if test.returncode else []

    # Most mistakes show in a few states, and the rest more often in a test than in the states that are left. canary.py
    # has one number of states.
    few = [] if family == "canary" else states(str(int(count) // 8))
    by += few or fixed() or states(count)
    return by


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 4
    # Eight at once in all: each job builds and runs its states with its share.
    FAST["THREADS"] = FAST["CARGO_BUILD_JOBS"] = FAST["RUST_TEST_THREADS"] = str(max(1, 8 // jobs))
    only = [a[2:] for a in args if a[2:] in FAMILIES and a.startswith("--")]
    args = [a for a in args if a != "--jobs" and a[2:] not in only]
    free = Queue()
    for n in range(jobs):
        free.put(os.path.join(HERE, "out", f"mutant-{n}"))

    def one(item):
        name, (file, code, mistake, family) = item
        dst = free.get()
        try:
            return name, seen(name, file, code, mistake, family, dst)
        except SystemExit as e:
            return name, e
        finally:
            free.put(dst)

    todo = [m for m in mutants().items() if (not args or m[0] in args) and (not only or m[1][3] in only)]
    if not todo or {*args} - {m[0] for m in todo}:
        sys.exit("mutants.py: no such mistake")
    # Where the code fails its checks without a mistake, each mistake would look as if it was seen.
    one_job = {k: FAST[k] for k in ("THREADS", "CARGO_BUILD_JOBS", "RUST_TEST_THREADS")}
    FAST.update(dict.fromkeys(one_job, "8"))
    for family in {m[1][3] for m in todo}:
        file, code, _, _ = next(m[1] for m in todo if m[1][3] == family)
        by = seen("no mistake", file, code, code, family, os.path.join(HERE, "out", "mutant-0"))
        if by:
            sys.exit(f"mutants.py: the code without a mistake is seen by {'; '.join(by)}")
    FAST.update(one_job)
    unseen = 0
    with ThreadPoolExecutor(jobs) as pool:
        for name, by in pool.map(one, todo):
            unseen += not by or isinstance(by, SystemExit)
            print(f"{by}" if isinstance(by, SystemExit) else f"{'seen  ' if by else 'UNSEEN'} {name}: {'; '.join(by)}", flush=True)
    print(f"mutants.py: {len(todo)} mistakes, unseen {unseen}")
    return 1 if unseen else 0


if __name__ == "__main__":
    sys.exit(main())
