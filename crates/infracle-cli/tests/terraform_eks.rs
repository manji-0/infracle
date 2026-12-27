//! EKS clusters and node groups as components of the import (docs/compute-roles.md, Implemented (P51d)):
//! what they run as, whom their access entries and the map `aws-auth` let in, and the verdicts that follow.
//! `prototype/permissions/compute/eks.py` checks the same over random states.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const B: &str = "222222222222";
const R: &str = "ap-northeast-1";
const Q: &str = "eu-west-1";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn with(mut r: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        if v.is_null() {
            r["values"].as_object_mut().unwrap().remove(k);
        } else {
            r["values"][k] = v.clone();
        }
    }
    r
}

fn document(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn role_arn(account: &str, name: &str) -> String {
    format!("arn:aws:iam::{account}:role/{name}")
}

/// `aws_iam_role.<label>` named `name`, which `service` runs as.
fn role_as(label: &str, account: &str, name: &str, service: &str) -> Value {
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": service}}]);
    res(
        &format!("aws_iam_role.{label}"),
        json!({"name": name, "arn": role_arn(account, name), "assume_role_policy": document(trust)}),
    )
}

const EC2: &str = "ec2.amazonaws.com";
const PODS: &str = "pods.eks.amazonaws.com";

fn role(name: &str, service: &str) -> Value {
    role_as(name, A, name, service)
}

/// `aws_iam_role.atk` of `account` with the statements.
fn atk_in(account: &str, statements: Value) -> Vec<Value> {
    vec![
        role_as("atk", account, "atk", "events.amazonaws.com"),
        res(
            "aws_iam_role_policy.atk",
            json!({"name": "p", "role": "atk", "policy": document(statements)}),
        ),
    ]
}

fn atk(statements: Value) -> Vec<Value> {
    atk_in(A, statements)
}

fn allow(action: Value, resource: &str) -> Value {
    json!({"Effect": "Allow", "Action": action, "Resource": resource})
}

fn deny(action: Value, resource: &str) -> Value {
    json!({"Effect": "Deny", "Action": action, "Resource": resource})
}

fn profile_as(label: &str, account: &str, name: &str, role: &str) -> Value {
    res(
        &format!("aws_iam_instance_profile.{label}"),
        json!({"name": name, "role": role,
               "arn": format!("arn:aws:iam::{account}:instance-profile/{name}")}),
    )
}

fn arn(service: &str, region: &str, account: &str, rest: &str) -> String {
    format!("arn:aws:{service}:{region}:{account}:{rest}")
}

struct Import {
    _dir: tempfile::TempDir,
    state: String,
    /// Without the marks, and with them.
    out: String,
    marked: String,
}

fn import(parts: Vec<Vec<Value>>) -> Import {
    let resources: Vec<Value> = parts.into_iter().flatten().collect();
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json").display().to_string();
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    Import {
        _dir: dir,
        out: unmarked(&path, &run.stdout),
        marked: run.stdout,
        state: path,
    }
}

impl Import {
    fn verdict(&self, set: &str, deed: &str, target: &str) -> String {
        let check = format!("cannot({set}, \"{deed}\", {target})");
        let (_dir, path) = fixture(&format!("{}\n{check}\n", self.out));
        let run = infracle(&["verify", &path]);
        let front = format!("{check}: ");
        let line = run.stdout.lines().find_map(|l| l.strip_prefix(&front));
        line.unwrap_or_else(|| panic!("{check}: {}{}\n{}", run.stdout, run.stderr, self.out))
            .to_string()
    }

    /// Whether `aws_iam_role.atk` may come to hold the set.
    fn holds(&self, set: &str) -> bool {
        match self.verdict("IamRoleAtk", "hold", set).as_str() {
            "unmet" => true,
            "met" => false,
            other => panic!("{other}"),
        }
    }

    fn may(&self, deed: &str, target: &str) -> bool {
        self.verdict("IamRoleAtk", deed, target) == "unmet"
    }

    fn line(&self, name: &str) -> &str {
        let front = format!("const {name}: ");
        let mut lines = self.out.lines();
        lines
            .find(|l| l.starts_with(&front))
            .unwrap_or_else(|| panic!("no {name} in {}", self.out))
    }

    /// The `runsAs` of a declaration, as it is written.
    fn runs_as(&self, name: &str) -> &str {
        let line = self.line(name);
        line.split_once("runsAs: [")
            .map_or("", |(_, rest)| rest.split(']').next().unwrap())
    }

    fn notes(&self, owner: &str) -> Vec<&str> {
        let front = format!("// note: {owner}: ");
        let lines = self.out.lines();
        lines.filter_map(|l| l.strip_prefix(&front)).collect()
    }

    fn noted(&self, owner: &str, text: &str) {
        let n = self.notes(owner);
        assert!(n.iter().any(|n| n.contains(text)), "{text}\n{}", self.out);
    }

    /// `drift` and `--check` find nothing between the state and its own import.
    fn is_followed(&self) {
        for text in [&self.out, &self.marked] {
            let (_dir, path) = fixture(text);
            let run = infracle(&["drift", &path, &self.state]);
            assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        }
        let (_dir, path) = fixture(&self.marked);
        let run = infracle(&["import", "terraform", &self.state, "-o", &path, "--check"]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    }
}

// ---- a cluster ---------------------------------------------------------------------------------------

fn issuer(region: &str, id: &str) -> String {
    format!("oidc.eks.{region}.amazonaws.com/id/{id}")
}

fn cluster_in(label: &str, region: &str, account: &str, id: &str) -> Value {
    res(
        &format!("aws_eks_cluster.{label}"),
        json!({"name": "main", "id": "main", "region": region, "arn": arn("eks", region, account, "cluster/main"),
               "role_arn": role_arn(account, "control"),
               "identity": [{"oidc": [{"issuer": format!("https://{}", issuer(region, id))}]}],
               "access_config": [{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": true}],
               "compute_config": []}),
    )
}

fn nodes_in(label: &str, region: &str, account: &str, role: &str) -> Value {
    res(
        &format!("aws_eks_node_group.{label}"),
        json!({"cluster_name": "main", "node_group_name": label, "region": region, "launch_template": [],
               "arn": arn("eks", region, account, &format!("nodegroup/main/{label}/7")),
               "node_role_arn": role_arn(account, role), "scaling_config": [{"min_size": 1}]}),
    )
}

/// The cluster `main` with the node group `web`, whose role is `node`.
fn cluster() -> Vec<Value> {
    vec![
        cluster_in("main", R, A, "ONE"),
        nodes_in("web", R, A, "node"),
        role("node", EC2),
    ]
}

/// `aws_iam_role.<name>`, which the pods of a cluster with the issuer take.
fn irsa(name: &str, issuer: &str) -> Value {
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
        "Principal": {"Federated": format!("arn:aws:iam::{A}:oidc-provider/{issuer}")},
        "Condition": {"StringEquals": {format!("{issuer}:sub"): "system:serviceaccount:prod:app"}}}]);
    with(
        role(name, EC2),
        json!({"assume_role_policy": document(trust)}),
    )
}

fn of_cluster(kind: &str, label: &str, values: Value) -> Value {
    let base = res(
        &format!("aws_eks_{kind}.{label}"),
        json!({"cluster_name": "main", "region": R}),
    );
    with(base, values)
}

fn entry(who: &str, kind: &str, groups: Value) -> Value {
    let own = arn("eks", R, A, &format!("access-entry/main/role/{A}/{who}/7"));
    of_cluster(
        "access_entry",
        who,
        json!({"principal_arn": role_arn(A, who), "type": kind, "kubernetes_groups": groups,
               "access_entry_arn": own}),
    )
}

fn policy_of(who: &str, policy: &str) -> Value {
    of_cluster(
        "access_policy_association",
        who,
        json!({"principal_arn": role_arn(A, who),
               "policy_arn": format!("arn:aws:eks::aws:cluster-access-policy/{policy}")}),
    )
}

/// A set with no right of its own.
fn nobody() -> Vec<Value> {
    atk(json!([allow(json!("s3:ListAllMyBuckets"), "*")]))
}

fn in_mode(mode: Value) -> Vec<Value> {
    let mut all = cluster();
    all[0]["values"]["access_config"] = mode;
    all
}

const MODES: &str = "API_AND_CONFIG_MAP";

fn map(kind: &str, data: Value) -> Value {
    let metadata = json!({"name": "aws-auth", "namespace": "kube-system"});
    let mut r = res(&format!("{kind}.auth"), json!({}));
    r["values"] = if kind == "kubernetes_manifest" {
        json!({"manifest": {"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": data}})
    } else {
        json!({"id": "kube-system/aws-auth", "metadata": [metadata], "data": data})
    };
    r
}

fn lets_in(who: &str, group: &str) -> Value {
    json!({"mapRoles": format!("- rolearn: {}\n  groups:\n  - {group}\n", role_arn(A, who))})
}

// ---- what a cluster runs as ----------------------------------------------------------------------------

#[test]
fn a_cluster_and_its_node_group_run_as_the_nodes_and_the_pods() {
    let import = import(vec![
        cluster(),
        vec![
            irsa("app", &issuer(R, "ONE")),
            role("queue", PODS),
            role("far", "events.amazonaws.com"),
            of_cluster(
                "pod_identity_association",
                "queue",
                json!({"role_arn": role_arn(A, "queue"), "target_role_arn": role_arn(A, "far")}),
            ),
        ],
        nobody(),
    ]);
    let runs = "IamRoleFar, IamRoleNode, IamRoleQueue, IdentityOidcOidcEksApNortheast1Amazonaws";
    for name in ["EksClusterMain", "EksNodeGroupWeb"] {
        assert_eq!(import.runs_as(name), runs, "{}", import.out);
        let line = import.line(name);
        assert!(
            line.contains(r#"type: "kubernetes", in: ApNortheast1"#),
            "{line}"
        );
        assert!(line.contains("compromisable: true"), "{line}");
    }
    // Who can be any service account needs no `sub`.
    assert!(
        !import.out.contains("of the trust policy is not read"),
        "{}",
        import.out
    );
    assert!(!import
        .notes("aws_iam_role.queue")
        .iter()
        .any(|n| n.contains("may run code")));
    import.is_followed();
}

#[test]
fn each_way_a_role_gets_into_a_cluster_is_read_or_noted() {
    let on = |more: Vec<Value>| {
        let import = import(vec![
            cluster(),
            vec![role("x", "events.amazonaws.com")],
            more,
        ]);
        import.is_followed();
        import
    };
    let x = || role_arn(A, "x");
    let mut auto = cluster();
    auto[0]["values"]["compute_config"] = json!([{"enabled": true, "node_role_arn": x()}]);
    let auto = import(vec![auto, vec![role("x", EC2)]]);
    let addon = |v: Value| on(vec![of_cluster("addon", "a", v)]);
    for import in [
        auto,
        addon(json!({"service_account_role_arn": x()})),
        addon(json!({"pod_identity_association": [{"role_arn": x(), "service_account": "s"}]})),
        on(vec![of_cluster(
            "capability",
            "ack",
            json!({"role_arn": x()}),
        )]),
        on(vec![entry("x", "EC2_LINUX", json!([]))]),
        on(vec![entry("x", "EC2", json!([]))]),
        on(vec![entry("x", "HYBRID_LINUX", json!([]))]),
        on(vec![entry("x", "HYPERPOD_LINUX", json!([]))]),
    ] {
        assert_eq!(
            import.runs_as("EksClusterMain"),
            "IamRoleNode, IamRoleX",
            "{}",
            import.out
        );
        assert_eq!(
            import.runs_as("EksNodeGroupWeb"),
            "IamRoleNode, IamRoleX",
            "{}",
            import.out
        );
    }
    let import = on(vec![of_cluster(
        "fargate_profile",
        "f",
        json!({"pod_execution_role_arn": x()}),
    )]);
    assert_eq!(import.runs_as("EksClusterMain"), "IamRoleNode");
    import.noted("aws_eks_cluster.main", "which their containers do not get");
    assert!(
        import.line("IamRoleX").contains("write(EksClusterMain"),
        "{}",
        import.out
    );
    // One that the state does not hold is said by its ARN.
    let gone = role_arn(A, "gone");
    let import = on(vec![of_cluster(
        "addon",
        "a",
        json!({"service_account_role_arn": gone}),
    )]);
    import.noted(
        "aws_eks_cluster.main",
        &format!("it runs as {gone}, which is not in the state"),
    );
}

#[test]
fn two_clusters_of_a_region_differ_in_the_path_of_their_issuer() {
    let mut next = cluster_in("next", R, A, "TWO");
    next["values"]["name"] = json!("next");
    next["values"]["arn"] = json!(arn("eks", R, A, "cluster/next"));
    let mut nodes = nodes_in("new", R, A, "other");
    nodes["values"]["cluster_name"] = json!("next");
    let state = |next: Value| {
        import(vec![
            cluster(),
            vec![
                next,
                nodes.clone(),
                role("other", EC2),
                irsa("one", &issuer(R, "ONE")),
                irsa("two", &issuer(R, "TWO")),
            ],
            atk(json!([allow(
                json!("eks:CreateAddon"),
                &arn("eks", R, A, "cluster/next")
            )])),
        ])
    };
    let both = state(next.clone());
    assert!(!both.holds("IamRoleOne"), "{}", both.out);
    assert!(both.holds("IamRoleTwo"), "{}", both.out);
    // One that does not give its issuer has each of the Region that is not the other's.
    for unknown in [
        json!([]),
        json!(null),
        json!([{"oidc": [{"issuer": null}]}]),
    ] {
        let mut bare = next.clone();
        bare["values"]["identity"] = unknown;
        let open = state(bare);
        assert!(!open.holds("IamRoleOne"), "{}", open.out);
        assert!(open.holds("IamRoleTwo"), "{}", open.out);
        open.noted("aws_eks_cluster.next", "the state does not give its issuer");
        open.noted("aws_iam_role.two", "of the trust policy is not read");
    }
}

#[test]
fn an_issuer_that_no_cluster_of_the_state_has_is_no_cluster_s() {
    let any = || atk(json!([allow(json!("eks:*"), "*")]));
    let import = import(vec![
        cluster(),
        vec![irsa("app", &issuer(R, "ELSEWHERE"))],
        any(),
    ]);
    assert!(!import.holds("IamRoleApp"), "{}", import.out);
    import.noted("aws_iam_role.app", "of the trust policy is not read");
}

#[test]
fn a_cluster_of_the_same_name_in_another_account_or_region_is_another() {
    let import = import(vec![
        cluster(),
        vec![
            cluster_in("far", R, B, "FAR"),
            nodes_in("far", R, B, "node"),
            role_as("far", B, "node", EC2),
            cluster_in("eu", Q, A, "EU"),
            nodes_in("eu", Q, A, "euro"),
            role("euro", EC2),
        ],
        atk(json!([allow(
            json!("eks:CreateAccessEntry"),
            &arn("eks", R, "*", "cluster/main")
        )])),
    ]);
    assert_eq!(import.runs_as("EksClusterMain"), "IamRoleNode");
    assert_eq!(import.runs_as("EksClusterFar"), "IamRoleFar");
    assert_eq!(import.runs_as("EksClusterEu"), "IamRoleEuro");
    assert!(import.holds("IamRoleNode"));
    assert!(!import.holds("IamRoleFar"));
    assert!(!import.holds("IamRoleEuro"));
}

/// A name without an account may be of each cluster of that name.
#[test]
fn what_does_not_show_its_cluster_is_read_on_each() {
    let mut nodes = nodes_in("web", R, A, "node");
    nodes["values"]["arn"] = Value::Null;
    let both = |nodes: Value| {
        import(vec![
            vec![
                cluster_in("main", R, A, "ONE"),
                cluster_in("far", R, B, "FAR"),
            ],
            vec![role("node", EC2), role_as("other", B, "other", EC2), nodes],
        ])
    };
    let import = both(nodes);
    assert!(import.runs_as("EksClusterMain").contains("IamRoleNode"));
    assert!(import.runs_as("EksClusterFar").contains("IamRoleNode"));
    // It may be a third one's too, so what runs on either is not settled.
    assert!(
        import.runs_as("EksClusterFar").contains("IamRoleOther"),
        "{}",
        import.out
    );
    import.noted(
        "aws_eks_node_group.web",
        "is aws_eks_cluster.main, aws_eks_cluster.far or",
    );
    let import = both(nodes_in("web", R, A, "node"));
    assert_eq!(import.runs_as("EksClusterMain"), "IamRoleNode");
}

#[test]
fn a_node_group_whose_cluster_is_not_in_the_state_may_run_as_any_pod_there() {
    let import = import(vec![
        vec![
            nodes_in("web", R, A, "node"),
            role("node", EC2),
            role("queue", PODS),
        ],
        vec![
            irsa("app", &issuer(R, "ONE")),
            irsa("eu", &issuer(Q, "TWO")),
            entry("team", "STANDARD", json!(["ops"])),
        ],
        vec![role("team", "events.amazonaws.com")],
        atk(json!([allow(
            json!("eks:CreateAddon"),
            &arn("eks", R, A, "cluster/main")
        )])),
    ]);
    for held in ["IamRoleNode", "IamRoleQueue", "IamRoleApp"] {
        assert!(import.holds(held), "{held}\n{}", import.out);
    }
    assert!(!import.holds("IamRoleEu"), "{}", import.out);
    assert!(
        import
            .line("IamRoleTeam")
            .contains("write(EksNodeGroupWeb)"),
        "{}",
        import.out
    );
    import.noted(
        "aws_eks_node_group.web",
        "the state does not show its cluster main",
    );
}

#[test]
fn a_cluster_with_no_nodes_in_the_state_may_run_as_any_instance_role() {
    let tag = json!([{"key": "kubernetes.io/cluster/main", "value": "owned", "propagate_at_launch": true}]);
    let base = |more: Vec<Value>| {
        import(vec![
            vec![
                cluster_in("main", R, A, "ONE"),
                role("one", EC2),
                role("two", EC2),
            ],
            vec![
                profile_as("one", A, "one", "one"),
                profile_as("two", A, "two", "two"),
            ],
            more,
        ])
    };
    assert_eq!(
        base(vec![]).runs_as("EksClusterMain"),
        "IamRoleOne, IamRoleTwo"
    );
    // Self-managed nodes carry a tag of their cluster.
    let group = res(
        "aws_autoscaling_group.nodes",
        json!({"name": "nodes", "region": R, "tag": tag, "launch_configuration": "lc",
               "arn": arn("autoscaling", R, A, "autoScalingGroup:x:autoScalingGroupName/nodes")}),
    );
    let launch = res(
        "aws_launch_configuration.lc",
        json!({"name": "lc", "region": R, "iam_instance_profile": "one",
               "arn": arn("autoscaling", R, A, "launchConfiguration:x:launchConfigurationName/lc")}),
    );
    let import = base(vec![group, launch]);
    assert_eq!(
        import.runs_as("EksClusterMain"),
        "IamRoleOne",
        "{}",
        import.out
    );
    import.noted(
        "aws_eks_cluster.main",
        "aws_autoscaling_group.nodes carries its tag",
    );
    let machine = res(
        "aws_instance.n",
        json!({"id": "i-1", "region": R, "arn": arn("ec2", R, A, "instance/i-1"), "iam_instance_profile": "two",
               "availability_zone": "ap-northeast-1a", "tags": {"kubernetes.io/cluster/main": "owned"}}),
    );
    assert_eq!(base(vec![machine]).runs_as("EksClusterMain"), "IamRoleTwo");
}

// ---- who writes it -----------------------------------------------------------------------------------------

#[test]
fn each_action_of_the_memo_reaches_the_cluster_it_names() {
    let on = |rest: &str| arn("eks", R, A, rest);
    for (action, rest) in [
        ("eks:AssociateAccessPolicy", "access-entry/main/role/*"),
        ("eks:UpdateAccessEntry", "access-entry/main/*"),
        ("eks:CreateAccessEntry", "cluster/main"),
        ("eks:AssociateIdentityProviderConfig", "cluster/main"),
        ("eks:UpdateCapability", "capability/main/*"),
        ("eks:CreateAddon", "cluster/main"),
        ("eks:UpdateAddon", "addon/main/coredns/*"),
    ] {
        let import = |rest: &str| {
            import(vec![
                cluster(),
                atk(json!([allow(json!(action), &on(rest))])),
            ])
        };
        let out = import(rest);
        assert!(out.may("write", "EksClusterMain"), "{action}\n{}", out.out);
        assert!(out.may("write", "EksNodeGroupWeb"), "{action}\n{}", out.out);
        assert!(out.holds("IamRoleNode"), "{action}");
        assert!(!out.may("delete", "EksClusterMain"), "{action}");
        let other = import(&rest.replace("/main", "/other"));
        assert!(
            !other.may("write", "EksClusterMain"),
            "{action}\n{}",
            other.out
        );
    }
    for (action, rest, name, other) in [
        (
            "eks:DeleteCluster",
            "cluster/main",
            "EksClusterMain",
            "EksNodeGroupWeb",
        ),
        (
            "eks:DeleteFargateProfile",
            "fargateprofile/main/*",
            "EksClusterMain",
            "EksNodeGroupWeb",
        ),
        (
            "eks:DeleteNodegroup",
            "nodegroup/main/web/*",
            "EksNodeGroupWeb",
            "EksClusterMain",
        ),
        (
            "eks:UpdateNodegroupConfig",
            "nodegroup/main/web/7",
            "EksNodeGroupWeb",
            "EksClusterMain",
        ),
    ] {
        let out = import(vec![
            cluster(),
            atk(json!([allow(json!(action), &on(rest))])),
        ]);
        assert!(out.may("delete", name), "{action}\n{}", out.out);
        assert!(!out.may("delete", other), "{action}\n{}", out.out);
        assert!(!out.may("write", name), "{action}");
    }
}

#[test]
fn a_new_version_of_a_node_group_needs_a_new_version_of_a_template() {
    let version = |more: &[&str]| {
        let mut actions = vec!["eks:UpdateNodegroupVersion"];
        actions.extend(more);
        import(vec![cluster(), atk(json!([allow(json!(actions), "*")]))])
    };
    assert!(!version(&[]).may("write", "EksClusterMain"));
    assert!(version(&["ec2:CreateLaunchTemplateVersion"]).may("write", "EksClusterMain"));
}

#[test]
fn an_entry_in_a_cluster_that_has_none_needs_the_mode_first() {
    let may = |mode: Value, actions: Value| {
        let state = vec![in_mode(mode), atk(json!([allow(actions, "*")]))];
        import(state).may("write", "EksClusterMain")
    };
    let old = json!([{"authentication_mode": "CONFIG_MAP"}]);
    for action in ["eks:CreateAccessEntry", "eks:UpdateAccessEntry"] {
        assert!(!may(old.clone(), json!(action)));
        assert!(may(old.clone(), json!([action, "eks:UpdateClusterConfig"])));
        for mode in [
            json!([]),
            json!(null),
            json!([{"authentication_mode": null}]),
            json!([{"authentication_mode": MODES}]),
        ] {
            assert!(may(mode, json!(action)));
        }
    }
}

#[test]
fn whoever_gets_onto_a_node_writes_its_group() {
    let command = atk(json!([allow(json!("ssm:SendCommand"), "*")]));
    let out = import(vec![cluster(), command.clone()]);
    assert!(out.may("write", "EksNodeGroupWeb"), "{}", out.out);
    // The nodes of the cluster are the group's, so it is by the role of a node that it is written.
    assert!(
        !out.line("IamRoleAtk").contains("EksClusterMain"),
        "{}",
        out.out
    );
    assert!(out.may("write", "EksClusterMain"), "{}", out.out);
    let own = vec![entry("own", "EC2_LINUX", json!([])), role("own", EC2)];
    let out = import(vec![cluster(), own, command]);
    assert!(
        out.line("IamRoleAtk").contains("EksClusterMain"),
        "{}",
        out.out
    );
    let out = import(vec![
        cluster(),
        atk(json!([allow(
            json!("autoscaling:UpdateAutoScalingGroup"),
            "*"
        )])),
    ]);
    assert!(out.may("delete", "EksNodeGroupWeb") && !out.may("delete", "EksClusterMain"));
}

#[test]
fn an_access_entry_lets_in_whom_its_policies_and_groups_say() {
    let with = |more: Vec<Value>| import(vec![cluster(), nobody(), more]);
    let policy = |p: &str| {
        with(vec![
            entry("atk", "STANDARD", json!([])),
            policy_of("atk", p),
        ])
    };
    for p in [
        "AmazonEKSClusterAdminPolicy",
        "AmazonEKSAdminPolicy",
        "AmazonEKSEditPolicy",
    ] {
        let out = policy(p);
        assert!(out.holds("IamRoleNode"), "{p}\n{}", out.out);
        assert!(
            out.notes("aws_eks_access_policy_association.atk")
                .is_empty(),
            "{}",
            out.out
        );
    }
    assert!(!policy("AmazonEKSViewPolicy").holds("IamRoleNode"));
    let out = policy("AmazonEKSSecretReaderPolicy");
    assert!(out.holds("IamRoleNode"));
    out.noted(
        "aws_eks_access_policy_association.atk",
        "what AmazonEKSSecretReaderPolicy lets its holder do is not read",
    );
    assert!(!with(vec![entry("atk", "STANDARD", json!([]))]).holds("IamRoleNode"));
    for (e, text) in [
        (
            entry("atk", "STANDARD", json!(["ops"])),
            "it is in the groups ops",
        ),
        (
            entry("atk", "STANDARD", Value::Null),
            "does not give the groups",
        ),
        (entry("atk", "FARGATE_LINUX", json!([])), "it lets nodes in"),
        (
            self::with(entry("atk", "x", json!([])), json!({"type": null})),
            "does not give the type",
        ),
        (
            self::with(
                entry("atk", "STANDARD", json!([])),
                json!({"principal_arn": null}),
            ),
            "every role and user of the state",
        ),
    ] {
        let out = with(vec![e, policy_of("atk", "AmazonEKSViewPolicy")]);
        if text.starts_with("every") {
            // Neither its groups nor who it is: only the second is asked of nobody else.
            assert!(out.holds("IamRoleNode"), "{text}\n{}", out.out);
            continue;
        }
        assert!(out.holds("IamRoleNode"), "{text}\n{}", out.out);
        out.noted("aws_eks_access_entry.atk", text);
        out.is_followed();
    }
    let unknown = self::with(policy_of("atk", "x"), json!({"policy_arn": null}));
    let out = with(vec![entry("atk", "STANDARD", json!([])), unknown]);
    assert!(out.holds("IamRoleNode"), "{}", out.out);
}

/// `arn:…:role/x` in the association's `id` is the principal's, which may be of another account than the
/// cluster.
#[test]
fn an_association_shows_no_account_of_its_cluster() {
    let mut p = policy_of("far", "AmazonEKSEditPolicy");
    let far = role_arn(B, "far");
    p["values"]["principal_arn"] = json!(far);
    p["values"]["id"] = json!(format!(
        "main#{far}#arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"
    ));
    let twin = vec![
        cluster_in("twin", R, B, "TWO"),
        nodes_in("twin", R, B, "node"),
        role_as("twin", B, "node", EC2),
    ];
    let out = import(vec![
        cluster(),
        twin,
        vec![role_as("far", B, "far", "events.amazonaws.com"), p],
    ]);
    for node in ["IamRoleNode", "IamRoleTwin"] {
        assert_eq!(
            out.verdict("IamRoleFar", "hold", node),
            "unmet",
            "{}",
            out.out
        );
    }
}

#[test]
fn an_entry_lets_in_a_principal_of_another_account() {
    let away = |account: &str| {
        let mut e = entry("ops", "STANDARD", json!(["ops"]));
        e["values"]["principal_arn"] = json!(role_arn(account, "ops"));
        import(vec![cluster(), vec![e]])
    };
    let out = away("333333333333");
    assert!(
        out.line("IdentityAccount333333333333")
            .contains("write(EksClusterMain"),
        "{}",
        out.out
    );
    // One of the state's own accounts that the state does not hold is no set.
    away(A).noted(
        "aws_eks_access_entry.ops",
        &format!("lets {} into", role_arn(A, "ops")),
    );
}

// ---- no policy of IAM keeps a principal out of a cluster that lets it in -----------------------------------

#[test]
fn a_deny_closes_the_ways_of_iam_and_no_access_entry() {
    let every = json!([
        allow(json!("eks:*"), "*"),
        deny(
            json!(["eks:*", "ssm:*", "ec2:*", "ec2-instance-connect:*"]),
            "*"
        )
    ]);
    assert!(!import(vec![cluster(), atk(every.clone())]).may("write", "EksClusterMain"));
    let in_it = vec![
        entry("atk", "STANDARD", json!([])),
        policy_of("atk", "AmazonEKSEditPolicy"),
    ];
    let out = import(vec![cluster(), atk(every.clone()), in_it.clone()]);
    assert!(out.may("write", "EksClusterMain"), "{}", out.out);
    assert!(!out.may("delete", "EksClusterMain"), "{}", out.out);
    out.noted(
        "aws_iam_role.atk (p)",
        "an access entry or the map aws-auth of the cluster",
    );

    let edge = format!("arn:aws:iam::{A}:policy/edge");
    let bound = |mut set: Vec<Value>, more: Vec<Value>| {
        set[0]["values"]["permissions_boundary"] = json!(edge);
        let policy = document(json!([
            allow(json!("s3:*"), "*"),
            deny(json!("eks:*"), "*")
        ]));
        let policy = res(
            "aws_iam_policy.edge",
            json!({"name": "edge", "arn": edge, "policy": policy}),
        );
        import(vec![cluster(), set, more, vec![policy]])
    };
    let free = || atk(json!([allow(json!("eks:*"), "*")]));
    assert!(!bound(free(), vec![]).may("write", "EksClusterMain"));
    assert!(bound(free(), in_it).may("write", "EksClusterMain"));
}

/// An SCP on the account of the caller: `Deny` statements, or the only `Allow` of its level. The cluster
/// has no node in the state: a node is let in past IAM, and an SCP binds the whole account, so that the
/// write of a cluster with a node role is not denied by one (docs/compute-roles.md).
fn under_scp(statements: Value, more: Vec<Value>) -> Import {
    let org = |kind: &str, id: &str| format!("arn:aws:organizations::{B}:{kind}/o-1/{id}");
    let account =
        |id: &str| json!({"id": id, "name": id, "arn": org("account", id), "status": "ACTIVE"});
    let mut listed = res(
        "aws_organizations_policies_for_target.a",
        json!({"target_id": A, "filter": "SERVICE_CONTROL_POLICY", "ids": ["p-1"]}),
    );
    listed["address"] = json!("data.aws_organizations_policies_for_target.a");
    listed["mode"] = json!("data");
    import(vec![
        vec![cluster_in("main", R, A, "ONE")],
        more,
        vec![
            role_as("root", B, "root", "events.amazonaws.com"),
            res(
                "aws_organizations_organization.org",
                json!({"id": "o-1", "arn": format!("arn:aws:organizations::{B}:organization/o-1"),
                       "master_account_id": B, "accounts": [account(A), account(B)],
                       "roots": [{"id": "r-1", "arn": org("root", "r-1"), "name": "Root"}]}),
            ),
            res(
                "aws_organizations_policy.scp",
                json!({"id": "p-1", "name": "scp", "type": "SERVICE_CONTROL_POLICY",
                       "content": document(statements), "arn": org("policy", "p-1")}),
            ),
            res(
                "aws_organizations_policy_attachment.scp",
                json!({"policy_id": "p-1", "target_id": A}),
            ),
            listed,
        ],
    ])
}

#[test]
fn an_scp_closes_the_ways_of_iam_and_no_access_entry() {
    let free = || atk(json!([allow(json!("eks:*"), "*")]));
    let entries = || {
        vec![
            entry("atk", "STANDARD", json!([])),
            policy_of("atk", "AmazonEKSEditPolicy"),
        ]
    };
    let everything = allow(json!("*"), "*");
    for statements in [
        json!([
            everything,
            deny(
                json!(["eks:*", "ssm:*", "ec2:*", "ec2-instance-connect:*"]),
                "*"
            )
        ]),
        json!([allow(json!("s3:*"), "*")]),
    ] {
        let out = under_scp(statements.clone(), free());
        assert!(!out.may("write", "EksClusterMain"), "{}", out.out);
        let out = under_scp(statements, [free(), entries()].concat());
        assert!(out.may("write", "EksClusterMain"), "{}", out.out);
    }
}

// ---- the map aws-auth --------------------------------------------------------------------------------------

#[test]
fn the_map_lets_its_roles_and_users_in() {
    let mode = || in_mode(json!([{"authentication_mode": MODES}]));
    for kind in [
        "kubernetes_config_map",
        "kubernetes_config_map_v1",
        "kubernetes_config_map_v1_data",
        "kubernetes_manifest",
    ] {
        let of = |data: Value| import(vec![mode(), nobody(), vec![map(kind, data)]]);
        assert!(
            of(lets_in("atk", "system:masters")).holds("IamRoleNode"),
            "{kind}"
        );
        let out = of(lets_in("atk", "ops"));
        assert!(out.holds("IamRoleNode"), "{kind}");
        out.noted(&format!("{kind}.auth"), "is in the groups ops");
        assert!(
            !of(lets_in("other", "system:masters")).holds("IamRoleNode"),
            "{kind}"
        );
        assert!(
            !out.out.contains(&format!("not modeled: {kind}")),
            "{}",
            out.out
        );
        out.is_followed();
        // What the state does not say, or says in a form that is not read, is not nobody.
        for data in [
            Value::Null,
            json!({"mapRoles": null}),
            json!({"mapRoles": "- *admins"}),
            json!({"mapRoles": "(sensitive)"}),
        ] {
            let out = of(data.clone());
            assert!(out.holds("IamRoleNode"), "{kind} {data}\n{}", out.out);
            out.noted(
                &format!("{kind}.auth"),
                "every role of the state is read as writing the cluster",
            );
        }
        // Of a map that is there, a key that is not maps nobody.
        for data in [
            json!({}),
            json!({"mapRoles": ""}),
            json!({"mapRoles": "[]"}),
        ] {
            assert!(!of(data.clone()).holds("IamRoleNode"), "{kind} {data}");
        }
    }
    let user = res(
        "aws_iam_user.ann",
        json!({"name": "ann", "arn": format!("arn:aws:iam::{A}:user/ann")}),
    );
    let data = json!({"mapUsers": json!([{"userarn": format!("arn:aws:iam::{A}:user/ann"), "groups": ["system:masters"]}]).to_string()});
    let out = import(vec![mode(), vec![user, map("kubernetes_config_map", data)]]);
    assert_eq!(
        out.verdict("IamUserAnn", "hold", "IamRoleNode"),
        "unmet",
        "{}",
        out.out
    );
}

#[test]
fn the_map_gives_the_role_of_nodes_without_its_path() {
    let deep = with(
        role("own", EC2),
        json!({"arn": role_arn(A, "team/deep/own")}),
    );
    let out = import(vec![
        in_mode(json!([{"authentication_mode": "CONFIG_MAP"}])),
        vec![
            deep,
            map("kubernetes_config_map", lets_in("own", "system:nodes")),
        ],
    ]);
    assert_eq!(
        out.runs_as("EksClusterMain"),
        "IamRoleNode, IamRoleOwn",
        "{}",
        out.out
    );
}

#[test]
fn the_map_names_no_cluster_and_one_that_reads_none_is_not_its() {
    let mut other = cluster_in("other", Q, A, "TWO");
    other["values"]["access_config"] = json!([]);
    let out = import(vec![
        in_mode(json!([{"authentication_mode": MODES}])),
        vec![
            other,
            cluster_in("new", Q, B, "NEW"),
            map("kubernetes_config_map", lets_in("atk", "ops")),
        ],
        nobody(),
    ]);
    assert!(
        out.may("write", "EksClusterMain") && out.may("write", "EksClusterOther"),
        "{}",
        out.out
    );
    assert!(!out.may("write", "EksClusterNew"), "{}", out.out);
    out.noted(
        "kubernetes_config_map.auth",
        "each of aws_eks_cluster.main and aws_eks_cluster.other",
    );
}

// ---- Decision 13: what is noted and not reached -----------------------------------------------------------

#[test]
fn the_creator_and_who_only_connects_get_a_note() {
    let connect = || {
        atk(json!([allow(
            json!(["eks:AccessKubernetesApi", "eks:DescribeCluster"]),
            "*"
        )]))
    };
    let of = |flag: Value| {
        let access = json!([{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": flag}]);
        import(vec![in_mode(access), connect()])
    };
    let made = "whoever created it administers it";
    for flag in [json!(true), Value::Null] {
        let out = of(flag);
        assert!(!out.may("write", "EksClusterMain") && !out.holds("IamRoleNode"));
        out.noted("aws_eks_cluster.main", made);
        out.noted(
            "aws_eks_cluster.main",
            "a set that can only connect to it gets nothing",
        );
    }
    let out = of(json!(false));
    assert!(
        !out.notes("aws_eks_cluster.main")
            .iter()
            .any(|n| n.contains(made)),
        "{}",
        out.out
    );
    let out = import(vec![in_mode(json!([])), connect()]);
    out.noted("aws_eks_cluster.main", made);
    out.noted(
        "aws_eks_cluster.main",
        "its map aws-auth may let sets in, and the state holds none",
    );
}

// ---- what the random states do not single out ------------------------------------------------------------

/// "an alternate host for the same discovery document and keys".
#[test]
fn a_provider_by_the_other_host_is_the_cluster_s() {
    let other = format!("oidc-eks.{R}.api.aws/id/ONE");
    let import = import(vec![
        cluster(),
        vec![irsa("app", &other)],
        atk(json!([allow(json!("eks:CreateAddon"), "*")])),
    ]);
    assert!(import.holds("IamRoleApp"), "{}", import.out);
}

#[test]
fn what_names_no_cluster_is_read_on_each() {
    let mut next = cluster_in("next", R, A, "TWO");
    next["values"]["name"] = json!("next");
    next["values"]["arn"] = json!(arn("eks", R, A, "cluster/next"));
    let addon = |name: Value| {
        let values = json!({"cluster_name": name, "service_account_role_arn": role_arn(A, "x"),
                            "arn": arn("eks", R, A, "addon/main/coredns/7")});
        let import = import(vec![
            cluster(),
            vec![
                next.clone(),
                role("x", PODS),
                of_cluster("addon", "a", values),
            ],
        ]);
        ["EksClusterMain", "EksClusterNext"].map(|c| import.runs_as(c).contains("IamRoleX"))
    };
    assert_eq!(addon(json!("main")), [true, false]);
    assert_eq!(addon(json!(null)), [true, true]);
}

#[test]
fn a_node_group_of_a_cluster_elsewhere_may_run_as_a_capability() {
    let role = role("ack", "capabilities.eks.amazonaws.com");
    let import = import(vec![vec![
        nodes_in("web", R, A, "node"),
        self::role("node", EC2),
        role,
    ]]);
    assert!(
        import.runs_as("EksNodeGroupWeb").contains("IamRoleAck"),
        "{}",
        import.out
    );
}

#[test]
fn what_is_off_is_not_read() {
    let auto = |enabled: Value| {
        let mut all = cluster();
        all[0]["values"]["compute_config"] =
            json!([{"enabled": enabled, "node_role_arn": role_arn(A, "x")}]);
        import(vec![all, vec![role("x", EC2)]])
            .runs_as("EksClusterMain")
            .contains("IamRoleX")
    };
    assert!(!auto(json!(false)));
    assert!(auto(json!(true)) && auto(json!(null)));
    // A block that the state does not give says nothing. An empty list says that there is none.
    let given = |block: Value| {
        let mut all = cluster();
        all[0]["values"]["compute_config"] = block;
        import(vec![all, vec![role("x", EC2)]])
    };
    assert_eq!(given(json!([])).runs_as("EksClusterMain"), "IamRoleNode");
    let out = given(json!(null));
    assert_eq!(out.runs_as("EksClusterMain"), "IamRoleNode, IamRoleX");
    out.noted(
        "aws_eks_cluster.main",
        "does not say whether Auto Mode makes nodes of it",
    );
    // Whichever role it is, the cluster lets it in.
    let own = out.verdict("IamRoleX", "write", "EksClusterMain");
    assert_eq!(own, "unmet", "{}", out.out);
    out.noted(
        "aws_eks_cluster.main",
        "each role that its nodes may have is read as writing it",
    );
}

/// Nodes that Auto Mode makes have a role, which a node class in the cluster may name instead of the block.
#[test]
fn auto_mode_without_its_role_may_have_any() {
    for block in [
        json!([{"enabled": true, "node_role_arn": null, "node_pools": []}]),
        json!([{"enabled": true, "node_role_arn": ""}]),
        json!([{"enabled": true}]),
        json!([{"enabled": null}]),
    ] {
        let mut all = cluster();
        all[0]["values"]["compute_config"] = block;
        let import = import(vec![all, vec![role("x", EC2)]]);
        for on in ["EksClusterMain", "EksNodeGroupWeb"] {
            assert_eq!(
                import.runs_as(on),
                "IamRoleNode, IamRoleX",
                "{}",
                import.out
            );
        }
        import.noted(
            "aws_eks_cluster.main",
            "does not say as which role Auto Mode makes nodes of it",
        );
        assert_eq!(
            import.verdict("IamRoleX", "write", "EksClusterMain"),
            "unmet"
        );
    }
}

/// The map gives a role by its name alone, and the state may lack the ARN of the one it means.
#[test]
fn a_name_in_the_map_is_a_role_of_its_account() {
    let deep = |label: &str, account: &str| {
        let role = role_as(label, account, "own", "events.amazonaws.com");
        with(role, json!({"arn": role_arn(account, "team/own")}))
    };
    let mode = || in_mode(json!([{"authentication_mode": MODES}]));
    let map = || map("kubernetes_config_map", lets_in("own", "system:masters"));
    let out = import(vec![mode(), vec![deep("near", A), deep("far", B), map()]]);
    let writes = |name: &str| out.line(name).contains("write(EksClusterMain");
    assert!(
        writes("IamRoleNear") && !writes("IamRoleFar"),
        "{}",
        out.out
    );
    let bare = with(role("own", "events.amazonaws.com"), json!({"arn": null}));
    let out = import(vec![mode(), vec![bare, map()]]);
    assert!(
        out.line("IamRoleOwn").contains("write(EksClusterMain"),
        "{}",
        out.out
    );
}

/// The map may be of the other cluster, whose nodes it shows. Those of this one are not in the state then.
#[test]
fn a_map_shows_the_nodes_of_one_cluster_alone() {
    let own = role("own", EC2);
    let other = role("other", EC2);
    let map = || map("kubernetes_config_map", lets_in("own", "system:nodes"));
    let mut next = cluster_in("next", R, A, "TWO");
    next["values"]["name"] = json!("next");
    next["values"]["arn"] = json!(arn("eks", R, A, "cluster/next"));
    let access = json!([{"authentication_mode": MODES}]);
    next["values"]["access_config"] = access.clone();
    let main = || {
        let mut main = cluster_in("main", R, A, "ONE");
        main["values"]["access_config"] = access.clone();
        main
    };
    let one = import(vec![vec![main(), own.clone(), other.clone(), map()]]);
    assert_eq!(one.runs_as("EksClusterMain"), "IamRoleOwn", "{}", one.out);
    let two = import(vec![vec![main(), next, own, other, map()]]);
    for name in ["EksClusterMain", "EksClusterNext"] {
        assert_eq!(two.runs_as(name), "IamRoleOther, IamRoleOwn", "{}", two.out);
    }
}

/// Each way is a `write` of its own on the cluster and on the node group. A verdict would not show one that is
/// missing: whoever writes the one holds the role of the nodes, which writes the other.
#[test]
fn each_way_in_is_an_item_on_the_cluster_and_on_its_node_group() {
    for actions in [
        json!(["eks:AssociateAccessPolicy"]),
        json!(["eks:CreateAccessEntry"]),
        json!(["eks:UpdateAccessEntry"]),
        json!(["eks:AssociateIdentityProviderConfig"]),
        json!(["eks:UpdateCapability"]),
        json!(["eks:CreateAddon"]),
        json!(["eks:UpdateAddon"]),
        json!([
            "eks:UpdateNodegroupVersion",
            "ec2:CreateLaunchTemplateVersion"
        ]),
        json!(["ssm:SendCommand"]),
        json!(["ssm:StartSession"]),
        json!(["ssm:ResumeSession"]),
        json!(["ssm:CreateAssociation"]),
        json!(["ssm:UpdateAssociation"]),
        json!(["ssm:CreateAssociationBatch"]),
        json!(["ssm:RegisterTaskWithMaintenanceWindow"]),
        json!(["ssm:UpdateMaintenanceWindowTask"]),
        json!(["ec2-instance-connect:SendSSHPublicKey"]),
        json!(["ec2-instance-connect:SendSerialConsoleSSHPublicKey"]),
        json!(["ec2:ModifyInstanceAttribute"]),
        json!(["ec2:CreateReplaceRootVolumeTask"]),
    ] {
        // Nodes that are in no node group are machines of the cluster itself.
        let own = entry(&role_arn(A, "own"), "EC2_LINUX", json!([]));
        let import = import(vec![
            cluster(),
            vec![role("own", EC2), own],
            atk(json!([allow(actions.clone(), "*")])),
        ]);
        let line = import.line("IamRoleAtk");
        assert!(
            line.contains("write(EksClusterMain, EksNodeGroupWeb)"),
            "{actions}: {line}"
        );
    }
}
