//! The networks and the security groups of the compute of AWS (docs/compute-roles.md, Implemented (P51f)).
//!
//! A subnet that the state does not settle may be any subnet of the VPC, one that the state does not hold among them,
//! which may be public: such a component is in the VPC, in each subnet of it that the state holds and on the Internet.
//! A group that the state does not settle may let anybody in. A subnet is as public as its route table, as for an
//! instance: whether a machine has a public address is not read.

use super::super::build::Ids;
use super::super::iam_names::joined;
use super::super::position::{At, Block, Door, From, Guard, Listed, Rest};
use super::super::registry::may_be_public;
use super::super::skeleton::Stand;
use super::super::state::{Address, Attrs, Resource};
use super::{Place, Reader};
use serde_json::Value;
use std::collections::BTreeSet;

/// What starts a task of ECS.
pub(super) struct Start<'a> {
    by: &'a Resource,
    /// `None`: any.
    definition: Option<String>,
    /// Its subnets and its groups. `None`: the state does not settle them.
    network: Option<(Listed<'a>, Listed<'a>)>,
}

impl<'a> Start<'a> {
    fn unsaid(by: &'a Resource) -> Self {
        Start {
            by,
            definition: None,
            network: None,
        }
    }
}

/// A text of a state machine that no run of it changes.
fn stated(v: &Value) -> Option<&str> {
    v.as_str().filter(|t| !t.starts_with("{%"))
}

const NARROW_ATTACHES: &str = "an override of its attaches narrows it";
const NARROW_GUARDS: &str = "an override of its guardedBy narrows it";

/// The network interfaces of it have no public address: what the state does not say of their groups lets nobody in
/// from the Internet.
fn no_address(at: &mut At<'_>) {
    for (g, _) in &mut at.guards {
        if matches!(g, Guard::Stand(Stand::Open)) {
            *g = Guard::Stand(Stand::Within);
        }
    }
}

/// The VPCs `vpcs` that the state holds and its subnets there. Without any in `vpcs`, those that may be in the account
/// and the Region of `at`.
fn networks_there<'a>(ids: &Ids<'a>, vpcs: &BTreeSet<&str>, at: &Place<'_>) -> Vec<&'a Address> {
    let known = ids.of_type("aws_vpc").iter().copied();
    let known = known.filter(|v| match vpcs.is_empty() {
        true => Place::of(v).near(at),
        false => v.id().is_some_and(|id| vpcs.contains(id)),
    });
    let subnets = ids.of_type("aws_subnet").iter().copied();
    let subnets = subnets.filter(|s| match s.attrs.text("vpc_id") {
        Some(of) if !vpcs.is_empty() => vpcs.contains(of),
        _ => Place::of(s).near(at),
    });
    known.chain(subnets).map(|r| &r.address).collect()
}

/// The networks of the state that `r`, a load balancer or an instance, may be on where the state does not settle its
/// subnets: those of its VPC, which a load balancer gives itself, or a subnet or a security group of `r`.
pub(in super::super) fn may_hold<'a>(ids: &Ids<'a>, r: &Resource) -> Vec<&'a Address> {
    let mut vpcs: BTreeSet<&str> = r.attrs.text("vpc_id").into_iter().collect();
    if vpcs.is_empty() {
        let named =
            ["subnets", "security_groups", "vpc_security_group_ids"].map(|k| r.attrs.texts(k));
        let named = named.iter().flatten().filter_map(|id| ids.by_id(id));
        vpcs.extend(named.filter_map(|r| r.attrs.text("vpc_id")));
    }
    networks_there(ids, &vpcs, &Place::of(r))
}

impl<'a> Reader<'a> {
    fn group_named(&self, id: &str) -> Option<&'a Resource> {
        let mut groups = self.ids.of_type("aws_security_group").iter().copied();
        groups.find(|g| g.id() == Some(id))
    }

    fn subnet_named(&self, id: &str) -> Option<&'a Resource> {
        let mut subnets = self.ids.of_type("aws_subnet").iter().copied();
        subnets.find(|s| s.id() == Some(id))
    }

    /// In a subnet that the state does not settle: of the VPCs `vpcs`, or of any there.
    fn anywhere(&self, vpcs: &BTreeSet<&str>, at: &Place<'_>, out: &mut At<'a>) {
        for network in networks_there(self.ids, vpcs, at) {
            out.on(network, false);
        }
        out.on_internet(false);
        out.adrift = true;
        let held = |id: &&str| {
            self.ids
                .of_type("aws_vpc")
                .iter()
                .any(|v| v.id() == Some(*id))
        };
        out.unseen = vpcs.is_empty() || !vpcs.iter().all(held);
    }

    /// Behind groups that the state does not settle: each there, and one that it does not hold.
    fn any_group(&self, vpcs: &BTreeSet<&str>, at: &Place<'_>, out: &mut At<'a>) {
        for g in self.ids.of_type("aws_security_group").iter().copied() {
            let one = match g.attrs.text("vpc_id") {
                Some(of) if !vpcs.is_empty() => vpcs.contains(of),
                _ => Place::of(g).near(at),
            };
            if let (true, Some(id)) = (one, g.id()) {
                out.behind(Guard::Group(id), false);
            }
        }
        out.unsaid = true;
        out.open();
    }

    /// Where something with these subnets and groups is, whose VPC another attribute may give. What has no group
    /// has the default one of the VPC: "If you do not specify a security group, the default security group for the
    /// VPC is used" (ECS), "Amazon EC2 uses the default security group for the VPC" (launch templates).
    pub(super) fn located(
        &self,
        subnets: &Listed<'a>,
        groups: &Listed<'a>,
        vpc: Option<&'a str>,
        at: &Place<'a>,
    ) -> At<'a> {
        let mut out = At::default();
        // All of them are of one VPC.
        let mut vpcs: BTreeSet<&str> = vpc.into_iter().collect();
        let mut missing: Vec<String> = Vec::new();
        let mut open_routes: Vec<String> = Vec::new();
        for id in &subnets.ids {
            match self.subnet_named(id) {
                Some(s) => {
                    out.on(&s.address, true);
                    vpcs.extend(s.attrs.text("vpc_id"));
                    if may_be_public(self.ids, s) {
                        open_routes.push(s.address.to_string());
                    }
                }
                None => {
                    let other = self.ids.by_id(id);
                    vpcs.extend(other.and_then(|r| r.attrs.text("vpc_id")));
                    missing.push((*id).to_string());
                }
            }
        }
        for g in groups.ids.iter().filter_map(|id| self.group_named(id)) {
            vpcs.extend(g.attrs.text("vpc_id"));
        }
        if !open_routes.is_empty() {
            out.on_internet(false);
            out.say(format!(
                "the state does not show whether {} has a route to an internet gateway; it is \
                 written as uncertain(Internet) too, which an attacker uses and no flow does; {NARROW_ATTACHES}",
                joined(&open_routes, "or")
            ));
        }
        let lack = match (&missing[..], subnets.rest) {
            ([], Rest::Nothing) => None,
            ([], _) => Some("the state does not give its subnets".to_string()),
            (ids, _) => Some(format!(
                "the state does not hold the subnet {}",
                joined(ids, "nor")
            )),
        };
        if let Some(lack) = lack {
            self.anywhere(&vpcs, at, &mut out);
            out.say(format!(
                "{lack}; an attacker is read as in each subnet there that the state holds and on the Internet, and no \
                 flow uses them; \
                 {NARROW_ATTACHES}"
            ));
        }
        self.guarded(groups, &vpcs, at, &mut out);
        out
    }

    fn guarded(
        &self,
        groups: &Listed<'a>,
        vpcs: &BTreeSet<&str>,
        at: &Place<'_>,
        out: &mut At<'a>,
    ) {
        let mut missing: Vec<String> = Vec::new();
        let mut has = |id: &'a str, sure: bool, out: &mut At<'a>| {
            out.behind(Guard::Group(id), sure);
            if self.group_named(id).is_none() {
                missing.push(id.to_string());
            }
        };
        for id in &groups.ids {
            has(id, true, out);
        }
        let mut unsaid = groups.rest == Rest::Unsaid;
        if groups.rest == Rest::Empty {
            let all = self.ids.of_type("aws_vpc").iter().copied();
            let of: Vec<&'a Resource> = all
                .filter(|v| v.id().is_some_and(|id| vpcs.contains(id)))
                .collect();
            let defaults: Vec<&'a str> = of
                .iter()
                .filter_map(|v| v.attrs.text("default_security_group_id"))
                .collect();
            unsaid = of.is_empty() || defaults.len() < of.len();
            for id in &defaults {
                has(id, of.len() == 1, out);
            }
        }
        if unsaid {
            self.any_group(vpcs, at, out);
            out.say(format!(
                "the state does not settle its security groups; anyone the routes carry is read as able to connect; \
                 {NARROW_GUARDS}"
            ));
        }
        if !missing.is_empty() {
            out.open();
            out.say(format!(
                "the state does not hold the security group {}, whose rules are then unknown; anyone the routes carry \
                 is read as able to connect; {NARROW_GUARDS}",
                joined(&missing, "nor")
            ));
        }
    }

    /// Anywhere there, behind any group.
    pub(super) fn unknown_place(&self, vpc: Option<&'a str>, at: &Place<'a>, lack: &str) -> At<'a> {
        let vpcs: BTreeSet<&str> = vpc.into_iter().collect();
        let mut out = At::default();
        self.anywhere(&vpcs, at, &mut out);
        self.any_group(&vpcs, at, &mut out);
        out.say(format!(
            "{lack}; an attacker is read as in each subnet there that the state holds and on the Internet, no flow uses \
             them, and it is open to anyone \
             the routes carry; an override of its attaches and its guardedBy narrows it"
        ));
        out
    }

    /// Where an instance of the state is.
    pub(super) fn instance_place(&self, i: &'a Resource) -> At<'a> {
        let subnets = match i.attrs.text("subnet_id") {
            Some(id) => Listed {
                ids: vec![id],
                rest: Rest::Nothing,
            },
            None => Listed::unsaid(),
        };
        let groups = Listed::of(&i.attrs, "vpc_security_group_ids").required();
        self.located(&subnets, &groups, None, &Place::of(i))
    }

    // ---- launch templates --------------------------------------------------------------------------------

    /// The groups that a launch template gives. "You can't create a launch template that specifies both instance level
    /// and network interface security groups" (EKS). Its subnets say nothing: "Amazon EC2 Auto Scaling ignores the
    /// subnets defined in the launch template in favor of what is specified in the Auto Scaling group", and EKS refuses
    /// them.
    pub(super) fn of_template(&self, t: &'a Resource) -> Listed<'a> {
        let (key, names) = ("network_interfaces", "security_group_names");
        let cards = t.attrs.blocks(key);
        let mut groups = Listed::of(&t.attrs, "vpc_security_group_ids");
        if !cards.is_empty() {
            groups.rest = Rest::Nothing;
        }
        let stated = |a: &Attrs, k: &str| a.has(k) || a.is_null(k);
        for card in &cards {
            let own = Listed::of(card, "security_groups");
            groups.ids.extend(own.ids);
            groups.rest = groups.rest.max(own.rest);
            // An interface that is there already has groups of its own.
            let made = "network_interface_id";
            if !stated(card, made) || card.text(made).is_some() {
                groups.rest = Rest::Unsaid;
            }
        }
        if !t.attrs.has(key) || t.attrs.is_partial(key) {
            groups.rest = Rest::Unsaid;
        }
        // By name they are of the default VPC, and no attribute says which VPC that is.
        let named = !Listed::of(&t.attrs, names).ids.is_empty();
        if named || !stated(&t.attrs, names) || t.attrs.is_partial(names) {
            groups.rest = Rest::Unsaid;
        }
        groups
    }

    // ---- what each kind says -------------------------------------------------------------------------------

    /// Where the machines of a group are: `launches` has the groups of each launch template or configuration of it, and
    /// whether that surely is the one. Without subnets of its own it is in those of the default VPC, which no attribute
    /// names.
    pub(super) fn group_place(
        &self,
        g: &'a Resource,
        launches: Vec<(Listed<'a>, bool)>,
        at: &Place<'a>,
    ) -> At<'a> {
        let mut out = At::default();
        for (groups, sure) in launches {
            let subnets = Listed::of(&g.attrs, "vpc_zone_identifier");
            out.add(self.located(&subnets, &groups, None, at).proved_if(sure));
        }
        out
    }

    /// The place that a block with subnets and security groups gives.
    pub(super) fn configured(&self, block: &'a Attrs, at: &Place<'a>) -> At<'a> {
        let subnets = Listed::of(block, "subnets").required();
        self.located(&subnets, &Listed::of(block, "security_groups"), None, at)
    }

    /// The network of the tasks that `from`, a service or a task set, runs: its own with the mode `awsvpc`, and that
    /// of the hosts with each other, "exposed container ports are mapped directly" to the host's. `hosts` says what of
    /// it is sure.
    pub(super) fn tasks_place(
        &self,
        from: &'a Attrs,
        definitions: &[&'a Resource],
        hosts: &Option<At<'a>>,
        at: &Place<'a>,
    ) -> At<'a> {
        let lack = "the state does not settle the network of its tasks";
        match Block::of(from, "network_configuration") {
            Block::Given(block) => self.configured(block, at),
            Block::None => {
                let own_card = |d: &&Resource| d.attrs.text("network_mode") == Some("awsvpc");
                match hosts {
                    Some(hosts) if !definitions.iter().any(own_card) => hosts.clone(),
                    _ => self.unknown_place(None, at, lack),
                }
            }
            Block::Unsaid => {
                let mut out = self.unknown_place(None, at, lack);
                out.add(hosts.clone().unwrap_or_default().assumed());
                out
            }
        }
    }

    /// A definition has no network of its own: whoever runs a task of it says where.
    pub(super) fn definition_place(&self, hosts: &Option<At<'a>>, at: &Place<'a>) -> At<'a> {
        let mut out = self.unknown_place(
            None,
            at,
            "a task definition does not say in which network a task of it runs, and no service of the state runs it",
        );
        out.add(hosts.clone().unwrap_or_default().assumed());
        out
    }

    /// "By default, an Express service utilizes subnets and security groups associated with the default VPC", and a
    /// load balancer that ECS makes for it lets in whoever gets to it.
    pub(super) fn express_place(&self, s: &'a Resource, at: &Place<'a>) -> At<'a> {
        let mut out = match Block::of(&s.attrs, "network_configuration") {
            Block::Given(block) => self.configured(block, at),
            _ => self.unknown_place(None, at, "the state does not give its network"),
        };
        out.behind(Guard::Stand(Stand::Open), true);
        out.say(
            "ECS makes a load balancer for it, which is not in the state and serves whoever gets to its subnets; it is \
             read as open to anyone the routes carry",
        );
        out
    }

    pub(super) fn build_place(&self, r: &'a Resource, at: &Place<'a>) -> At<'a> {
        let mut out = self.build_vpc(r, at);
        // "connect your fleet to a VPC to access private resources during usage". No page says that the project's own
        // VPC is then left out.
        let environment = Block::of(&r.attrs, "environment");
        let fleet = match &environment {
            Block::Given(e) => Block::of(e, "fleet"),
            _ => Block::Unsaid,
        };
        let held = match &fleet {
            Block::Given(f) => {
                let all = self.ids.of_type("aws_codebuild_fleet").iter().copied();
                let mut named = all.filter(|x| x.arn().is_some() && x.arn() == f.text("fleet_arn"));
                named.next()
            }
            _ => None,
        };
        let on = match (&fleet, held) {
            (Block::None, _) => None,
            (_, Some(fleet)) => Some(self.build_vpc(fleet, &Place::of(fleet))),
            (Block::Given(_), None) => {
                Some(self.unknown_place(None, at, "the state does not hold the fleet it runs on"))
            }
            (Block::Unsaid, None) => Some(self.unknown_place(
                None,
                at,
                "the state does not say whether it runs on a fleet, which has a network of its own",
            )),
        };
        if let Some(on) = on {
            if matches!(Block::of(&r.attrs, "vpc_config"), Block::None) {
                out = on;
            } else {
                out.add(on);
            }
        }
        for environment in r.attrs.blocks("environment") {
            for server in environment.blocks("docker_server") {
                for id in server.texts("security_group_ids") {
                    out.behind(Guard::Group(id), true);
                    if self.group_named(id).is_none() {
                        out.open();
                    }
                }
            }
        }
        out
    }

    /// The VPC of a project or of a fleet.
    fn build_vpc(&self, r: &'a Resource, at: &Place<'a>) -> At<'a> {
        match Block::of(&r.attrs, "vpc_config") {
            Block::Given(block) => {
                let subnets = Listed::of(block, "subnets").required();
                let groups = Listed::of(block, "security_group_ids").required();
                // "assigning a … public IP address is not supported by Amazon EC2 for any network interfaces" of it.
                let mut out = self.located(&subnets, &groups, block.text("vpc_id"), at);
                no_address(&mut out);
                out
            }
            Block::None => {
                let mut out = At::outside();
                out.say("it runs outside every VPC: it gets to the Internet, and nothing connects to it");
                out
            }
            Block::Unsaid => self.unknown_place(
                None,
                at,
                "the state does not say in which VPC it runs, if in any",
            ),
        }
    }

    /// The networks of the connections of a Glue job: "If a job doesn't need to run in your virtual private cloud (VPC)
    /// subnet", it has none.
    pub(super) fn glue_place(&self, r: &'a Resource, at: &Place<'a>) -> At<'a> {
        const LACK: &str = "the state does not settle the network of its connections";
        let mut out = At::default();
        let names = r.attrs.texts("connections");
        let key = "physical_connection_requirements";
        if !(r.attrs.has("connections") || r.attrs.is_null("connections"))
            || r.attrs.is_partial("connections")
        {
            out.add(self.unknown_place(None, at, LACK));
        }
        for name in names {
            let found = self.named("aws_glue_connection", "name", name, at);
            let sure = self.is_sure(&found, at);
            if !sure {
                out.add(self.unknown_place(None, at, LACK));
            }
            for c in found {
                out.add(match Block::of(&c.attrs, key) {
                    Block::Given(block) => {
                        let subnets = match block.text("subnet_id") {
                            Some(id) => Listed {
                                ids: vec![id],
                                rest: Rest::Nothing,
                            },
                            None => Listed::unsaid(),
                        };
                        let groups = Listed::of(block, "security_group_id_list").required();
                        // "Each elastic network interface is assigned a private IP address".
                        let mut one = self.located(&subnets, &groups, None, at).proved_if(sure);
                        no_address(&mut one);
                        one
                    }
                    Block::None => At::default(),
                    Block::Unsaid => self.unknown_place(None, at, LACK),
                });
            }
        }
        if out.networks.is_empty() && out.internet.is_none() {
            out = At::outside();
            out.say(
                "it runs outside every VPC: it gets to the Internet, and nothing connects to it",
            );
        }
        out
    }

    /// The networks of the compute environments a job may be sent to, and one that the state does not hold.
    pub(super) fn batch_place(&self, r: &'a Resource, at: &Place<'a>) -> At<'a> {
        if r.attrs.is_set("eks_properties") {
            return self.unknown_place(
                None,
                at,
                "its jobs run in an EKS cluster, which it does not name",
            );
        }
        const LACK: &str = "the state does not settle the network of its compute environment";
        // `SubmitJob` names the queue, "The job queue where the job is submitted", and the queue its environments.
        let mut out = self.unknown_place(
            None,
            at,
            "a job definition does not say in which compute environment a job of it runs, and the state may not hold \
             each",
        );
        for e in self
            .ids
            .of_type("aws_batch_compute_environment")
            .iter()
            .copied()
        {
            let place = Place::of(e);
            if !place.near(at) {
                continue;
            }
            let Block::Given(c) = Block::of(&e.attrs, "compute_resources") else {
                out.add(self.unknown_place(None, &place, LACK));
                continue;
            };
            let subnets = Listed::of(c, "subnets").required();
            let mut groups = Listed::of(c, "security_group_ids");
            // "You must specify one or more security groups … or using a launch template". "If security groups are
            // specified using both …, the values in `securityGroupIds` are used".
            if groups.rest == Rest::Empty {
                let mut from: Vec<Listed<'a>> = Vec::new();
                for spec in c.blocks("launch_template") {
                    let (id, name) = (
                        spec.text("launch_template_id"),
                        spec.text("launch_template_name"),
                    );
                    let (found, lacks) = self.templates(id, name, spec.text("version"), &place);
                    from.extend(found.into_iter().map(|t| self.of_template(t).required()));
                    from.extend((!lacks.is_empty()).then(Listed::unsaid));
                }
                groups = Listed::unsaid();
                if !from.is_empty() {
                    let whole = from.iter().all(|l| l.rest == Rest::Nothing);
                    groups.rest = if whole { Rest::Nothing } else { Rest::Unsaid };
                    groups.ids = from.into_iter().flat_map(|l| l.ids).collect();
                }
            }
            out.add(self.located(&subnets, &groups, None, &place).assumed());
        }
        out
    }

    // ---- what starts a task ------------------------------------------------------------------------------------

    /// What of the state starts tasks of ECS by itself, and the network it gives them.
    pub(super) fn starts(&self) -> Vec<Start<'a>> {
        let mut out = Vec::new();
        for (ty, on, outer, inner) in [
            ("aws_cloudwatch_event_target", "arn", None, "ecs_target"),
            (
                "aws_scheduler_schedule",
                "arn",
                Some("target"),
                "ecs_parameters",
            ),
            (
                "aws_pipes_pipe",
                "target",
                Some("target_parameters"),
                "ecs_task_parameters",
            ),
        ] {
            for r in self.ids.of_type(ty).iter().copied() {
                let blocks = outer.map_or(vec![&r.attrs], |k| r.attrs.blocks(k));
                let whole = !blocks.is_empty();
                let given = blocks.iter().flat_map(|b| b.blocks(inner));
                let given: Vec<&'a Attrs> = given.collect();
                // What starts no task has the ARN of something else.
                let ecs = |a: &Attrs| a.text(on).is_some_and(|t| t.contains(":ecs:"));
                let ecs = ecs(&r.attrs) || blocks.iter().any(|b| ecs(b));
                let none = whole
                    && blocks
                        .iter()
                        .all(|b| matches!(Block::of(b, inner), Block::None));
                if given.is_empty() && ecs && !none {
                    out.push(Start::unsaid(r));
                }
                for g in given {
                    let mut start = Start::unsaid(r);
                    start.definition = g.text("task_definition_arn").map(String::from);
                    let mut nets = g.blocks("network_configuration");
                    if ty == "aws_pipes_pipe" {
                        let within = nets.iter().flat_map(|n| n.blocks("aws_vpc_configuration"));
                        nets = within.collect();
                    }
                    if let Some(net) = nets.first() {
                        let subnets = Listed::of(net, "subnets").required();
                        start.network = Some((subnets, Listed::of(net, "security_groups")));
                    }
                    out.push(start);
                }
            }
        }
        for r in self.ids.of_type("aws_sfn_state_machine").iter().copied() {
            let text = r.attrs.text("definition");
            match text.and_then(|t| serde_json::from_str::<Value>(t).ok()) {
                Some(json) => self.tasks_of(&json, r, &mut out),
                None => out.push(Start::unsaid(r)),
            }
        }
        out
    }

    /// The tasks that the states of a state machine start.
    fn tasks_of(&self, json: &Value, by: &'a Resource, out: &mut Vec<Start<'a>>) {
        match json {
            Value::Object(o) => {
                let resource = o.get("Resource").and_then(Value::as_str);
                if resource.is_some_and(|r| r.contains(":ecs:runTask")) {
                    let given = o.get("Parameters").or(o.get("Arguments"));
                    let mut start = Start::unsaid(by);
                    let definition = given.and_then(|g| g.get("TaskDefinition"));
                    start.definition = definition.and_then(stated).map(String::from);
                    let net = given.and_then(|g| g.get("NetworkConfiguration"));
                    if let Some(net) = net.and_then(|n| n.get("AwsvpcConfiguration")) {
                        let subnets = self.listed(net, "Subnets", |id| self.subnet_named(id));
                        let groups = self.listed(net, "SecurityGroups", |id| self.group_named(id));
                        start.network = Some((subnets.required(), groups));
                    }
                    out.push(start);
                }
                o.values().for_each(|v| self.tasks_of(v, by, out));
            }
            Value::Array(items) => items.iter().for_each(|v| self.tasks_of(v, by, out)),
            _ => {}
        }
    }

    /// The resources whose ids a list of `net` gives. One that the state does not hold, or that a run gives, is unsaid.
    fn listed(
        &self,
        net: &Value,
        key: &str,
        find: impl Fn(&str) -> Option<&'a Resource>,
    ) -> Listed<'a> {
        let mut out = Listed::unsaid();
        let Some(items) = net.get(key).and_then(Value::as_array) else {
            if net.get(key).is_none() && net.get(format!("{key}.$")).is_none() {
                out.rest = Rest::Empty;
            }
            return out;
        };
        let found = |v: &Value| find(stated(v)?)?.id();
        out.ids = items.iter().filter_map(found).collect();
        out.rest = match items.len() {
            0 => Rest::Empty,
            n if n == out.ids.len() => Rest::Nothing,
            _ => Rest::Unsaid,
        };
        out
    }

    /// Whether `start` may start a task of `definitions`, or of one that a service calls `named`.
    fn may_start(
        &self,
        start: &Start<'a>,
        definitions: &[&'a Resource],
        named: &[Option<&str>],
        at: &Place<'a>,
    ) -> bool {
        let Some(value) = start.definition.as_deref() else {
            return Place::of(start.by).near(at);
        };
        let (name, place) = match value.split_once(":task-definition/") {
            Some((_, name)) => (name, Place::in_arn(value)),
            None => (value, Place::of(start.by)),
        };
        if !place.near(at) {
            return false;
        }
        let is_it = |d: &&Resource| d.arn() == Some(value);
        if self.ids.of_type(super::DEFINITION).iter().any(is_it) {
            return definitions.iter().any(is_it);
        }
        // Another revision may be the one that the service has by now.
        fn family(name: &str) -> &str {
            let name = name.rsplit('/').next().unwrap_or(name);
            name.split(':').next().unwrap_or(name)
        }
        let theirs = definitions.iter().map(|d| d.attrs.text("family"));
        let mut theirs = theirs.chain(named.iter().map(|n| n.map(family)));
        theirs.any(|f| f.is_none_or(|f| f == family(name)))
    }

    /// Where the tasks of a service run that something else starts: "This structure specifies the VPC subnets and
    /// security groups associated with the task" (EventBridge, Pipes and Scheduler).
    pub(super) fn started_place(
        &self,
        starts: &[Start<'a>],
        definitions: &[&'a Resource],
        named: &[Option<&str>],
        at: &Place<'a>,
    ) -> At<'a> {
        let mut out = At::default();
        for start in starts {
            if !self.may_start(start, definitions, named, at) {
                continue;
            }
            let by = &start.by.address;
            let of = Place::of(start.by);
            let place = match &start.network {
                Some((subnets, groups)) => self.located(subnets, groups, None, &of),
                None => {
                    let lack = format!(
                        "the state does not settle the network of the tasks that {by} starts"
                    );
                    self.unknown_place(None, &of, &lack)
                }
            };
            out.add(place.proved_if(false));
            out.say(format!(
                "{by} starts a task of its definition, or may, in a network that it gives; it is read as there too; an \
                 override of its attaches and its guardedBy narrows it"
            ));
        }
        out
    }

    // ---- EKS -------------------------------------------------------------------------------------------------

    /// The endpoint of a cluster and the network interfaces of its control plane. "By default, this API server endpoint
    /// is public to the internet"; "The cluster security group doesn't affect the public endpoint."
    pub(super) fn cluster_place(&self, r: &'a Resource, at: &Place<'a>) -> At<'a> {
        let Block::Given(c) = Block::of(&r.attrs, "vpc_config") else {
            return self.unknown_place(None, at, "the state does not give its network");
        };
        let subnets = Listed::of(c, "subnet_ids").required();
        let groups = Listed::of(c, "security_group_ids");
        let mut out = self.located(&subnets, &groups, c.text("vpc_id"), at);
        out.add(self.cluster_group(r, at));
        no_address(&mut out);
        let public = c.flag("endpoint_public_access");
        if public != Some(false) {
            out.on_internet(public == Some(true));
            let cidrs = Listed::of(c, "public_access_cidrs");
            if cidrs.rest == Rest::Nothing {
                let from = cidrs.ids.into_iter().map(From::Cidr).collect();
                let name = "public endpoint";
                out.behind(Guard::Own(Door { name, from }), true);
            } else {
                out.open();
            }
            let sure = match public {
                Some(_) => "its public endpoint is on",
                None => {
                    "the state does not say whether its public endpoint is on, and it is read as on"
                }
            };
            let whom = match cidrs.rest {
                Rest::Nothing => "",
                _ => "; the state does not say whom that lets in, and it is read as letting in everybody",
            };
            out.say(format!(
                "{sure}{whom}; whoever connects to it still has to be let in by the cluster"
            ));
        }
        out.say(
            "what its services and ingresses expose, and the groups that a pod may have of its own, are in the cluster \
             and not in the state",
        );
        out
    }

    /// The group EKS makes for a cluster, which "Managed node groups" and the pods on Fargate have.
    fn cluster_group(&self, r: &'a Resource, at: &Place<'a>) -> At<'a> {
        let mut out = At::default();
        let blocks = r.attrs.blocks("vpc_config");
        let c = blocks.first();
        let group = c.and_then(|c| c.text("cluster_security_group_id"));
        let listed = match group {
            Some(id) => Listed {
                ids: vec![id],
                rest: Rest::Nothing,
            },
            None => Listed::unsaid(),
        };
        let vpcs: BTreeSet<&str> = c.and_then(|c| c.text("vpc_id")).into_iter().collect();
        self.guarded(&listed, &vpcs, at, &mut out);
        out
    }

    /// The pods of a Fargate profile. "A Pod running on Fargate isn't assigned a public IP address, so only private
    /// subnets … are accepted".
    pub(super) fn fargate_place(
        &self,
        f: &'a Resource,
        cluster: Option<&'a Resource>,
        at: &Place<'a>,
    ) -> At<'a> {
        let subnets = Listed::of(&f.attrs, "subnet_ids").required();
        // The group of a cluster that the state does not hold may be any there.
        let own = Listed {
            ids: Vec::new(),
            rest: cluster.map_or(Rest::Unsaid, |_| Rest::Nothing),
        };
        let mut out = self.located(&subnets, &own, None, at);
        if let Some(c) = cluster {
            out.add(self.cluster_group(c, at));
        }
        no_address(&mut out);
        out
    }

    /// The nodes of a node group. "If you specify custom security groups in the launch template …, Amazon EKS doesn't
    /// add the cluster security group."
    pub(super) fn nodes_place(
        &self,
        n: &'a Resource,
        clusters: &[Option<&'a Resource>],
        at: &Place<'a>,
    ) -> At<'a> {
        let subnets = Listed::of(&n.attrs, "subnet_ids").required();
        let mut own = Listed {
            ids: Vec::new(),
            rest: Rest::Nothing,
        };
        let mut with_cluster = false;
        let key = "launch_template";
        match Block::of(&n.attrs, key) {
            Block::None => with_cluster = true,
            Block::Unsaid => {
                own = Listed::unsaid();
                with_cluster = true;
            }
            Block::Given(spec) => {
                let (found, lacks) =
                    self.templates(spec.text("id"), spec.text("name"), spec.text("version"), at);
                if !lacks.is_empty() {
                    own = Listed::unsaid();
                    with_cluster = true;
                }
                for t in found {
                    let groups = self.of_template(t);
                    match groups.rest {
                        Rest::Empty => with_cluster = true,
                        Rest::Unsaid => {
                            own.rest = Rest::Unsaid;
                            with_cluster = true;
                        }
                        Rest::Nothing => {}
                    }
                    own.ids.extend(groups.ids);
                }
            }
        }
        // The group of a cluster that the state does not hold may be any there.
        if with_cluster && (clusters.is_empty() || clusters.iter().any(Option::is_none)) {
            own.rest = Rest::Unsaid;
        }
        let mut out = self.located(&subnets, &own, None, at);
        if with_cluster {
            let sure = clusters.len() == 1;
            for c in clusters.iter().flatten() {
                out.add(self.cluster_group(c, at).proved_if(sure));
            }
        }
        // "If you specify an Amazon EC2 SSH key but do not specify a source security group …, then the port on the
        // nodes is opened to the internet (0.0.0.0/0)."
        match Block::of(&n.attrs, "remote_access") {
            Block::None => {}
            Block::Given(access) => {
                let from = Listed::of(access, "source_security_group_ids");
                let name = "remote access";
                let sources = match from.rest {
                    Rest::Nothing => from.ids.into_iter().map(From::Group).collect(),
                    _ => vec![From::Cidr("0.0.0.0/0")],
                };
                out.behind(
                    Guard::Own(Door {
                        name,
                        from: sources,
                    }),
                    true,
                );
            }
            Block::Unsaid => {
                out.open();
                out.say(format!(
                    "the state does not say who may connect to its nodes by SSH; everybody is read as able to; \
                     {NARROW_GUARDS}"
                ));
            }
        }
        out.say(
            "what the services and ingresses of its cluster expose on it is in the cluster and not in the state",
        );
        out
    }
}
