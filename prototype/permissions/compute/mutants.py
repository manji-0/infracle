#!/usr/bin/env python3
"""mutants.py [--jobs N] [--aws] [--eks] [--google] [--gke] [NAME...]: does some check see a mistake in the rows and the
conditions of P51b, P51c and P51d?

Plants one mistake at a time in a copy of the crates (out/mutant-N, untracked): each row of
`iam_actions.rs` on compute that runs as a role is taken out, and each condition of MISTAKES is broken. A
mistake is seen when `hosts.py` fails over 600 states, or `checks.py`, or the tests `terraform_compute_aws`
and `terraform_compute`. The rows of `iam_gcp.rs` on the compute of P51c and the conditions of GOOGLE are
broken the same way, with `groups.py` over 1,500 states and the tests of GOOGLE_TESTS, and those of EKS
with `eks.py` over 1,500 states and the tests `terraform_eks`, and those of GKE with `gke.py` over 1,500 states
and the tests `terraform_gke`. Fails when a mistake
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
    "group: the capacity goes to zero whatever the least": (C, 'least.is_none_or(|n| n == 0)', 'least.is_none_or(|_| true)'),
    "group: the capacity never goes to zero": (C, 'least.is_none_or(|n| n == 0)', 'least.is_none_or(|_| false)'),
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
    "note: what is outside the state is not": (N, "a.read = a.deed != \"read\" && (reading_of(a).is_some() || is_read_of_clusters(a));", "a.read = true;"),
    "note: a target group is not named": (C, "if groups.is_empty() || roles.is_empty() {", "if true {"),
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
    "cluster: Auto Mode is not read": (E, 'match auto.text("node_role_arn").filter(|a| !a.is_empty()) {', 'match auto.text("node_role_arn").filter(|_| false) {'),
    "cluster: Auto Mode without its role has none": (E, 'Auto Mode makes nodes of it";\n                    self.any_nodes(&mut c, what, out);', 'Auto Mode makes nodes of it";\n                    let _ = what;'),
    "cluster: an empty role of Auto Mode is a role": (E, '.filter(|a| !a.is_empty())', ''),
    "cluster: Auto Mode that is off is on": (E, 'if auto.flag("enabled") == Some(false) {', 'if false {'),
    "cluster: no nodes shown is no role": (E, "            if !c.shown {", "            if false {"),
    "cluster: the machines of no component are not its": (E, "        if c.bare {", "        if false {"),
    "cluster: every machine is its": (E, "        if c.bare {", "        if true {"),
    "node: it does not write the cluster": (E, "            c.admitted.push((Caller::Set(&r.address), by));\n        }\n        c.own.add(roles);", "            let _ = r;\n        }\n        c.own.add(roles);"),
    "node: it is not in runsAs": (E, "        c.own.add(roles);\n    }\n\n    /// The role of an ARN.", "        let _ = roles.notes;\n    }\n\n    /// The role of an ARN."),
    "node: a group whose cluster is open shows the nodes": (E, "                self.node_role(c, n.attrs.text(\"node_role_arn\"), &n.address, out);\n                c.shown |= of.sure;", "                self.node_role(c, n.attrs.text(\"node_role_arn\"), &n.address, out);\n                c.shown = true;"),
    "node: a group shows no nodes": (E, "                self.node_role(c, n.attrs.text(\"node_role_arn\"), &n.address, out);\n                c.shown |= of.sure;", "                self.node_role(c, n.attrs.text(\"node_role_arn\"), &n.address, out);"),
    "node: the role of Fargate is not let in": (E, "                self.admit_arn(c, role, &f.address);", "                let _ = role;"),
    "node: the tag of a group is not read": (E, "                    self.joins(&mut clusters[*i], g.of, &g.own.found, of.sure, out);", "                    self.joins(&mut clusters[*i], g.of, &[], of.sure, out);"),
    "node: the tag of an instance is not read": (E, "                    self.joins(&mut clusters[*c], i, &roles, of.sure, out);", "                    self.joins(&mut clusters[*c], i, &[], of.sure, out);"),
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
    "group: a new version of it needs nothing": (E, '        Some(("ec2:CreateLaunchTemplateVersion", template)),', "        { let _ = template; None },"),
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
    "cluster: the listed node pools are not read": (K, '                add(&mut c.runs, node(config, r));\n            }\n        }\n        // "For responses', '                let _ = config;\n            }\n        }\n        // "For responses'),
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
    "aws": ("hosts.py", "600", ["terraform_compute_aws", "terraform_compute"]),
    "eks": ("eks.py", "1500", ["terraform_eks", "terraform_compute"]),
    "google": ("groups.py", "1500", GOOGLE_TESTS),
    "gke": ("gke.py", "1500", ["terraform_gke", "terraform_compute", "terraform_compute_gcp"]),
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
ROW = re.compile(r'^ +\(\s*"([^"]+)",\s*Deed::(\w+),\s*Kind::(\w+),\s*(?:true|false),?\s*(?:Source::\w+,\s*)?\),\n', re.M)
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
    text = open(os.path.join(ROOT, CODE, A)).read()
    for m in re.finditer(r'^    way\(\s*"([^"]+)",\s*(\w+),\s*(\w+),.*?\),\n', text, re.M | re.S):
        eks = m[3] in ("Eks", "Nodegroup")
        out[f"{'EKS ' if eks else ''}row: {m[1]} {m[2]} {m[3]}"] = (A, m[0], "", "eks" if eks else "aws")
    for front, want in (("Google row", 17), ("EKS row", 49), ("GKE row", 76)):
        rows = sum(k.startswith(front) for k in out)
        if rows != want:
            sys.exit(f"mutants.py: {rows} rows of {front}, not {want}")
    return out


# A mistake is built for one short run.
FAST = {**os.environ, "CARGO_PROFILE_RELEASE_INCREMENTAL": "true", "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}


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
    script = FAMILIES[family]
    states = run(sys.executable, os.path.join(here, script[0]), b, script[1], "77")
    if f" {script[1]} states (" not in states.stdout:
        sys.exit(f"mutants.py: {name}: {script[0]} did not run\n{states.stdout[-500:]}{states.stderr[-1500:]}")
    if states.returncode:
        lines = states.stdout.splitlines()
        by.append(script[0] + " (" + ("a wrong met" if any("false met" in x for x in lines) else "too wide or too narrow") + ")")
    if not by and run(sys.executable, os.path.join(here, "checks.py"), b).returncode:
        by.append("checks.py")
    if not by:
        tests = [x for t in script[2] for x in ("--test", t)]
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
    for family in {m[1][3] for m in todo}:
        file, code, _, _ = next(m[1] for m in todo if m[1][3] == family)
        by = seen("no mistake", file, code, code, family, os.path.join(HERE, "out", "mutant-0"))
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
