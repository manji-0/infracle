//! The managed data stores of docs/terraform.md (T5): Aurora, ElastiCache with cluster mode
//! disabled and Memorystore for Redis, on the states of two pattern experiments
//! (`prototype/terraform/patterns/aws-ecs-aurora-redis/` and `gcp-cloudrun-sql/`), each changed
//! as a test needs. The hand-written halves of `samples/terraform-aurora-redis/` and
//! `samples/terraform-memorystore/` are checked against the file each changed state generates:
//! they name only the roles, so they resolve against every one of them and the verdict follows
//! the state.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};
use std::path::Path;

const AWS: &str = "prototype/terraform/patterns/aws-ecs-aurora-redis/state.json";
const GCP: &str = "prototype/terraform/patterns/gcp-cloudrun-sql/state.json";
const AWS_SAMPLE: &str = "terraform-aurora-redis";
const GCP_SAMPLE: &str = "terraform-memorystore";

const CLUSTER: &str = "aws_rds_cluster.main";
const READER: &str = "aws_rds_cluster_instance.main[\"reader\"]";
const WRITER: &str = "aws_rds_cluster_instance.main[\"writer\"]";
const CACHE: &str = "aws_elasticache_replication_group.main";
const REDIS: &str = "google_redis_instance.cache";

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn state(path: &str) -> Value {
    serde_json::from_str(&read(&repo_root().join(path))).unwrap()
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .expect("the state has root resources")
}

/// The values of the resource at `address`. A test that edits a resource the state does not
/// have has edited nothing, so it fails here.
fn values<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    &mut resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))["values"]
}

/// Sets an attribute to a value it does not have yet.
fn set(state: &mut Value, address: &str, attr: &str, value: Value) {
    let values = values(state, address);
    assert_ne!(values[attr], value, "{address}.{attr} already is {value}");
    values[attr] = value;
}

fn remove(state: &mut Value, address: &str) {
    let all = resources(state);
    let before = all.len();
    all.retain(|r| r["address"] != address);
    assert_eq!(all.len(), before - 1, "the state has no {address}");
}

/// A state written to a file, with what `import` makes of it beside the hand-written half of
/// `sample`, as in the sample's own directory.
struct Generated {
    dir: tempfile::TempDir,
    /// Without its marks.
    text: String,
}

impl Generated {
    fn new(sample: &str, state: &Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
        let run = infracle(&["import", "terraform", &path.display().to_string()]);
        assert_eq!(run.code, 0, "{}", run.stderr);
        std::fs::write(dir.path().join("generated.infra"), &run.stdout).unwrap();
        std::fs::write(
            dir.path().join("intent.infra"),
            read(
                &repo_root()
                    .join("samples")
                    .join(sample)
                    .join("intent.infra"),
            ),
        )
        .unwrap();
        Generated {
            dir,
            text: unmarked(&path.display().to_string(), &run.stdout),
        }
    }

    fn intent(&self) -> String {
        self.dir.path().join("intent.infra").display().to_string()
    }

    fn state(&self) -> String {
        self.dir.path().join("state.json").display().to_string()
    }

    fn verify(&self) -> Run {
        infracle(&["verify", &self.intent()])
    }

    /// The declaration line of `name`.
    fn decl(&self, name: &str) -> &str {
        let head = format!("const {name}: ");
        self.text
            .lines()
            .find(|l| l.starts_with(&head))
            .unwrap_or_else(|| panic!("no {name} in:\n{}", self.text))
    }
}

/// The verdict a `verify` gives a check, the words after its `: `.
fn verdict<'a>(run: &'a Run, check: &str) -> &'a str {
    run.stdout
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{check}: ")))
        .unwrap_or_else(|| panic!("no {check} in:\n{}{}", run.stdout, run.stderr))
}

/// Runs `drift` of the sample against `state`.
fn drift(sample: &str, state: &Value) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
    let model = repo_root()
        .join("samples")
        .join(sample)
        .join("intent.infra")
        .display()
        .to_string();
    infracle(&["drift", &model, &path.display().to_string()])
}

/// The diagnostics of a run, each from its code on: a sample's path is absolute.
fn findings(run: &Run) -> Vec<&str> {
    run.stdout
        .lines()
        .filter_map(|l| {
            l.find(" error[")
                .or_else(|| l.find(" warning["))
                .map(|at| &l[at + 1..])
        })
        .collect()
}

// ---- the samples ------------------------------------------------------------------------------

/// Regenerate them with
/// `infracle import terraform prototype/terraform/patterns/aws-ecs-aurora-redis/state.json > samples/terraform-aurora-redis/generated.infra`
/// and the same for `gcp-cloudrun-sql` and `samples/terraform-memorystore/`.
#[test]
fn import_writes_the_generated_half_of_each_sample() {
    for (state, sample) in [(AWS, AWS_SAMPLE), (GCP, GCP_SAMPLE)] {
        let run = infracle(&["import", "terraform", state]);
        assert_eq!(run.code, 0);
        let path = repo_root()
            .join("samples")
            .join(sample)
            .join("generated.infra");
        assert_eq!(run.stdout, read(&path), "{sample}");
    }
}

#[test]
fn each_sample_matches_the_state_it_was_generated_from() {
    let run = drift(AWS_SAMPLE, &state(AWS));
    assert_eq!((run.code, findings(&run)), (0, vec![]), "{}", run.stdout);
    // Cloud Run is the member of the backend service, by its serverless endpoint group.
    let run = drift(GCP_SAMPLE, &state(GCP));
    assert_eq!((run.code, findings(&run)), (0, vec![]), "{}", run.stdout);
}

// ---- Aurora -----------------------------------------------------------------------------------

#[test]
fn an_aurora_cluster_over_two_zones_is_a_multi_az_failover_role_of_its_instances() {
    let g = Generated::new(AWS_SAMPLE, &state(AWS));
    assert_eq!(
        g.decl("RdsClusterMain"),
        "const RdsClusterMain: AuroraMultiAz = { label: \"aws_rds_cluster.main\", needs: 1, \
         switchover: 60s, replication: \"sync\", terraform: \"aws_rds_cluster.main\" }"
    );
    // Neither instance is the writer in the state: the lower promotion tier is the primary,
    // though the reader comes first.
    let writer = g.decl("RdsClusterInstanceMainWriter");
    assert!(
        writer.contains("in: ApNortheast1a, attaches: [SubnetPrivateA], guardedBy: [SecurityGroupDb], fulfils: [primary(RdsClusterMain)]"),
        "{writer}"
    );
    let reader = g.decl("RdsClusterInstanceMainReader");
    assert!(
        reader.contains("type: \"rdbms\", in: ApNortheast1c, attaches: [SubnetPrivateC], guardedBy: [SecurityGroupDb], fulfils: [RdsClusterMain]"),
        "{reader}"
    );
    assert!(g.text.contains(
        "// note: aws_rds_cluster.main: switchover 60s is AWS's typical failover time, not an upper bound"
    ));
    assert_eq!(verdict(&g.verify(), "survives(Orders, LoseA)"), "met  [up]");
}

#[test]
fn the_writer_flag_chooses_the_primary_before_the_promotion_tier() {
    let mut s = state(AWS);
    set(&mut s, READER, "writer", json!(true));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g
        .decl("RdsClusterInstanceMainReader")
        .contains("fulfils: [primary(RdsClusterMain)]"));
    assert!(g
        .decl("RdsClusterInstanceMainWriter")
        .contains("fulfils: [RdsClusterMain]"));
}

#[test]
fn an_instance_of_a_mocked_state_joins_its_cluster_by_id_and_of_a_real_one_by_identifier() {
    let mut s = state(AWS);
    for i in [READER, WRITER] {
        set(&mut s, i, "cluster_identifier", json!("orders-db"));
    }
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g.decl("RdsClusterMain").contains("AuroraMultiAz"));
    assert!(g.decl("RdsClusterInstanceMainReader").contains("fulfils"));
}

#[test]
fn an_aurora_cluster_without_its_reader_is_a_plain_role_and_loses_the_zone() {
    let mut s = state(AWS);
    remove(&mut s, READER);
    let g = Generated::new(AWS_SAMPLE, &s);
    assert_eq!(
        g.decl("RdsClusterMain"),
        "const RdsClusterMain: Role = { label: \"aws_rds_cluster.main\", needs: 1, replication: \"none\", terraform: \
         \"aws_rds_cluster.main\" }"
    );
    assert!(g
        .decl("RdsClusterInstanceMainWriter")
        .starts_with("const RdsClusterInstanceMainWriter: AuroraSingleAz = { label: \"aws_rds_cluster_instance.main[\\\"writer\\\"]\", in: ApNortheast1a,"));
    assert!(!g.text.contains("RdsClusterInstanceMainReader"));
    let run = g.verify();
    assert_eq!(verdict(&run, "survives(Orders, LoseA)"), "unmet  [down]");
    assert_eq!(verdict(&run, "survives(Orders, LoseC)"), "met  [up]");
}

#[test]
fn an_aurora_cluster_in_one_zone_is_a_failover_role_without_the_multi_az_type() {
    let mut s = state(AWS);
    set(
        &mut s,
        READER,
        "availability_zone",
        json!("ap-northeast-1a"),
    );
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g.decl("RdsClusterMain").starts_with(
        "const RdsClusterMain: Role = { label: \"aws_rds_cluster.main\", needs: 1, mode: \"failover\", switchover: 60s, replication: \"sync\","
    ));
    assert!(g
        .decl("RdsClusterInstanceMainReader")
        .contains("in: ApNortheast1a, attaches: [SubnetPrivateA]"));
    assert_eq!(
        verdict(&g.verify(), "survives(Orders, LoseA)"),
        "unmet  [down]"
    );
}

#[test]
fn a_global_or_cross_region_aurora_cluster_is_its_own_region_with_a_note() {
    let mut s = state(AWS);
    set(
        &mut s,
        CLUSTER,
        "global_cluster_identifier",
        json!("orders-global"),
    );
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g.decl("RdsClusterMain").contains("AuroraMultiAz"));
    assert!(g.text.contains(
        "// note: aws_rds_cluster.main: global_cluster_identifier orders-global: the cross-region replica is not modeled"
    ));
}

#[test]
fn an_elasticache_group_of_a_global_datastore_is_its_own_region_with_a_note() {
    let mut s = state(AWS);
    let before = Generated::new(AWS_SAMPLE, &state(AWS));
    set(
        &mut s,
        CACHE,
        "global_replication_group_id",
        json!("ldgnf-orders-global"),
    );
    let g = Generated::new(AWS_SAMPLE, &s);
    assert_eq!(
        g.decl("ElasticacheReplicationGroupMain"),
        before.decl("ElasticacheReplicationGroupMain")
    );
    assert!(g.text.contains(
        "// note: aws_elasticache_replication_group.main: global_replication_group_id ldgnf-orders-global: the global datastore's other regions are not modeled"
    ));
}

#[test]
fn drift_reports_a_removed_reader_on_its_member_and_the_cluster_type() {
    let mut s = state(AWS);
    remove(&mut s, READER);
    let run = drift(AWS_SAMPLE, &s);
    let found = findings(&run);
    assert_eq!(found.len(), 2, "{}", run.stdout);
    assert!(found[0].contains("error[DriftKind]: `RdsClusterMain` extends `AuroraMultiAz`, but the state's `aws_rds_cluster.main` is a `Role`"), "{}", run.stdout);
    assert!(
        found[1].contains("error[DriftMissing]: `RdsClusterInstanceMainReader` writes terraform"),
        "{}",
        run.stdout
    );
}

#[test]
fn drift_reports_a_reader_moved_to_the_writers_zone() {
    let mut s = state(AWS);
    set(
        &mut s,
        READER,
        "availability_zone",
        json!("ap-northeast-1a"),
    );
    let run = drift(AWS_SAMPLE, &s);
    let found = findings(&run);
    assert_eq!(found.len(), 2, "{}", run.stdout);
    assert!(found[0].contains("error[DriftKind]: `RdsClusterMain` extends `AuroraMultiAz`"));
    assert!(found[1].contains("error[DriftMismatch]: `RdsClusterInstanceMainReader` differs from the state's `aws_rds_cluster_instance.main[\"reader\"]`: in: model [`ap-northeast-1c`], state [`ap-northeast-1a`]"), "{}", run.stdout);
}

/// The members of a cluster are resources, so the role compares their zones by address. A model
/// that writes the cluster as a plain failover role over the same instances is right only while
/// they share a zone.
#[test]
fn drift_compares_the_zones_of_the_instances_and_the_type_of_a_plain_cluster_role() {
    let mut one_zone = state(AWS);
    set(
        &mut one_zone,
        READER,
        "availability_zone",
        json!("ap-northeast-1a"),
    );
    let g = Generated::new(AWS_SAMPLE, &one_zone);
    // The model of the one-zone state against itself, then against the state over two zones.
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert_eq!(findings(&run), Vec::<&str>::new(), "{}", run.stdout);
    let (_dir, base) = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, serde_json::to_string(&state(AWS)).unwrap()).unwrap();
        let path = path.display().to_string();
        (dir, path)
    };
    let run = infracle(&["drift", &g.intent(), &base]);
    let found = findings(&run);
    assert!(
        found.iter().any(|f| f.contains(
            "error[DriftKind]: `RdsClusterMain` does not extend `AuroraMultiAz`, but the state's `aws_rds_cluster.main` is a `AuroraMultiAz`"
        )),
        "{}",
        run.stdout
    );
    // The role's type is right, its reader is not where the state has it: the role compares the
    // zones of its members.
    let text = read(&g.dir.path().join("generated.infra"))
        .edit("import { ", "import { AuroraMultiAz, ")
        .edit(
            "const RdsClusterMain: Role = { label: \"aws_rds_cluster.main\", needs: 1, mode: \"failover\",",
            "const RdsClusterMain: AuroraMultiAz = { label: \"aws_rds_cluster.main\", needs: 1,",
        );
    std::fs::write(g.dir.path().join("generated.infra"), text).unwrap();
    let run = infracle(&["drift", &g.intent(), &base]);
    assert!(
        run.stdout.contains("`RdsClusterMain` differs from the state's `aws_rds_cluster.main`: member zones: model [`ap-northeast-1a`], state [`ap-northeast-1a`, `ap-northeast-1c`]"),
        "{}",
        run.stdout
    );
}

// ---- ElastiCache ------------------------------------------------------------------------------

#[test]
fn a_replication_group_with_automatic_failover_is_a_failover_role_of_its_nodes_with_no_switchover()
{
    let g = Generated::new(AWS_SAMPLE, &state(AWS));
    assert_eq!(
        g.decl("ElasticacheReplicationGroupMain"),
        "const ElasticacheReplicationGroupMain: ElastiCacheMultiAz = { label: \
         \"aws_elasticache_replication_group.main\", needs: 1, mode: \"failover\", replication: \
         \"async\", terraform: \"aws_elasticache_replication_group.main\" }"
    );
    assert!(g.decl("ElasticacheReplicationGroupMainNode1").contains(
        "type: \"cache\", in: ApNortheast1a, attaches: [SubnetPrivateA], guardedBy: [SecurityGroupCache], fulfils: [primary(ElasticacheReplicationGroupMain)]"
    ));
    assert!(g.decl("ElasticacheReplicationGroupMainNode2").contains(
        "in: ApNortheast1c, attaches: [SubnetPrivateC], guardedBy: [SecurityGroupCache], fulfils: [ElasticacheReplicationGroupMain], account: AwsAccount111111111111 }"
    ));
}

/// The generated role writes no `switchover`, so a model that does not write one stops, and
/// the note says how to write it.
#[test]
fn a_cache_failover_role_stops_check_until_the_model_writes_a_switchover() {
    let g = Generated::new(AWS_SAMPLE, &state(AWS));
    assert!(g.text.contains(
        "check stops with SwitchoverMissing until intent.infra writes a bound you trust, such as `override ElasticacheReplicationGroupMain { switchover: 30s }`"
    ));
    let intent = read(Path::new(&g.intent())).edit(
        "override ElasticacheReplicationGroupMain { switchover: 30s }\n",
        "",
    );
    std::fs::write(g.intent(), intent).unwrap();
    let run = infracle(&["check", &g.intent()]);
    assert_eq!(run.code, 1);
    assert!(
        run.stdout.contains("error[SwitchoverMissing]: role `ElasticacheReplicationGroupMain` has mode failover but no `switchover`"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_replication_group_of_one_node_is_a_plain_role_and_loses_the_zone() {
    let mut s = state(AWS);
    set(&mut s, CACHE, "num_cache_clusters", json!(1));
    set(
        &mut s,
        CACHE,
        "preferred_cache_cluster_azs",
        json!(["ap-northeast-1a"]),
    );
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g.decl("ElasticacheReplicationGroupMain").starts_with(
        "const ElasticacheReplicationGroupMain: Role = { label: \"aws_elasticache_replication_group.main\", needs: 1, replication: \"none\", terraform:"
    ));
    assert!(g.decl("ElasticacheReplicationGroupMainNode1").starts_with(
        "const ElasticacheReplicationGroupMainNode1: ElastiCacheSingleAz = { label: \"aws_elasticache_replication_group.main (node1)\", in: ApNortheast1a,"
    ));
    assert!(!g.text.contains("ElasticacheReplicationGroupMainNode2"));
    let run = g.verify();
    assert_eq!(verdict(&run, "survives(Orders, LoseA)"), "unmet  [down]");
    assert_eq!(verdict(&run, "survives(Orders, LoseC)"), "met  [up]");
}

#[test]
fn replicas_without_automatic_failover_take_no_writes_and_are_left_in_a_note() {
    let mut s = state(AWS);
    set(&mut s, CACHE, "automatic_failover_enabled", json!(false));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g.decl("ElasticacheReplicationGroupMain").starts_with(
        "const ElasticacheReplicationGroupMain: Role = { label: \"aws_elasticache_replication_group.main\", needs: 1, replication: \"none\", terraform:"
    ));
    assert!(g.decl("ElasticacheReplicationGroupMainNode1").starts_with(
        "const ElasticacheReplicationGroupMainNode1: Component = { label: \"aws_elasticache_replication_group.main (node1)\", type: \"cache\", in: oneOf(ApNortheast1a, ApNortheast1c),"
    ));
    assert!(!g.text.contains("ElasticacheReplicationGroupMainNode2"));
    assert!(g.text.contains(
        "// note: aws_elasticache_replication_group.main: automatic failover is off, so its 1 replica(s) take no writes and are not members"
    ));
    assert!(verdict(&g.verify(), "survives(Orders, LoseA)")
        .starts_with("not decided (PlacementsDisagree"));
}

#[test]
fn automatic_failover_without_multi_az_is_a_plain_failover_role() {
    let mut s = state(AWS);
    set(&mut s, CACHE, "multi_az_enabled", json!(false));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g.decl("ElasticacheReplicationGroupMain").starts_with(
        "const ElasticacheReplicationGroupMain: Role = { label: \"aws_elasticache_replication_group.main\", needs: 1, mode: \"failover\", replication: \"async\","
    ));
    assert_eq!(verdict(&g.verify(), "survives(Orders, LoseA)"), "met  [up]");
}

/// The cache of the AWS state with cluster mode: three shards, each a primary and a replica,
/// with `node_group_configuration` as the provider reads it back from 6.20.0 (docs/cluster-mode.md).
fn cluster_mode(s: &mut Value) {
    set(s, CACHE, "num_node_groups", json!(3));
    set(s, CACHE, "num_cache_clusters", json!(6));
    set(s, CACHE, "replicas_per_node_group", json!(1));
    set(s, CACHE, "preferred_cache_cluster_azs", Value::Null);
    set(
        s,
        CACHE,
        "parameter_group_name",
        json!("default.redis7.cluster.on"),
    );
    let group = |id: &str, primary: &str, replica: &str, slots: &str| {
        json!({ "node_group_id": id, "primary_availability_zone": primary,
                "replica_availability_zones": [replica], "replica_count": 1, "slots": slots,
                "primary_outpost_arn": "", "replica_outpost_arns": [] })
    };
    set(
        s,
        CACHE,
        "node_group_configuration",
        json!([
            group("0002", "ap-northeast-1c", "ap-northeast-1a", "5462-10922"),
            group("0001", "ap-northeast-1a", "ap-northeast-1c", "0-5461"),
            group("0003", "ap-northeast-1a", "ap-northeast-1c", "10923-16383"),
        ]),
    );
}

/// The hand-written half for a cluster-mode cache: a bound on each shard's switchover, and the
/// sample's tasks.
const CLUSTER_INTENT: &str = r#"import { EcsTask } from "aws"
extends "./generated.infra"
override RdsClusterMain { switchover: 60s }
override ElasticacheReplicationGroupMainShard0001 { switchover: 30s }
override ElasticacheReplicationGroupMainShard0002 { switchover: 30s }
override ElasticacheReplicationGroupMainShard0003 { switchover: 30s }
const TaskA: EcsTask = { label: "orders task (1a)", in: ApNortheast1a, attaches: [SubnetPrivateA],
  fulfils: [LbTargetGroupApp], requires: [RdsClusterMain, ElasticacheReplicationGroupMain] }
const TaskC: EcsTask = { label: "orders task (1c)", in: ApNortheast1c, attaches: [SubnetPrivateC],
  fulfils: [LbTargetGroupApp], requires: [RdsClusterMain, ElasticacheReplicationGroupMain] }
const Orders: Service = { label: "orders", requires: [LbAppEntry] }
const LoseA: Scenario = { label: "lose ap-northeast-1a", fails: [ApNortheast1a] }
survives(Orders, LoseA)
"#;

/// `import` of `state`, with [`CLUSTER_INTENT`] beside it.
fn cluster_generated(state: &Value) -> Generated {
    let g = Generated::new(AWS_SAMPLE, state);
    std::fs::write(g.dir.path().join("intent.infra"), CLUSTER_INTENT).unwrap();
    g
}

#[test]
fn cluster_mode_is_a_shards_role_of_failover_shards_by_node_group() {
    let mut s = state(AWS);
    cluster_mode(&mut s);
    let g = cluster_generated(&s);
    assert!(g
        .decl("ElasticacheReplicationGroupMain")
        .contains(r#"mode: "shards", quorum: "majority""#));
    // Shards by `node_group_id`, the primary first, each node in its own zone and subnet.
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0002")
        .contains(r#"needs: 1, mode: "failover", replication: "async", fulfils: [ElasticacheReplicationGroupMain]"#));
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0002Node1")
        .contains("in: ApNortheast1c, attaches: [SubnetPrivateC]"));
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0002Node1")
        .contains("fulfils: [primary(ElasticacheReplicationGroupMainShard0002)]"));
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0002Node2")
        .contains("in: ApNortheast1a"));
    // AWS's even split leaves one slot over: no share and no note.
    assert!(!g.text.contains("share("), "{}", g.text);
    assert!(!g.text.contains("count of slots"), "{}", g.text);
    assert!(g.text.contains(
        "such as `override ElasticacheReplicationGroupMainShard0001 { switchover: 30s }`, `override ElasticacheReplicationGroupMainShard0002"
    ));
    let run = g.verify();
    assert_eq!(verdict(&run, "survives(Orders, LoseA)"), "met  [up]");
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert_eq!(run.code, 0, "{}", run.stdout);
}

/// `drift` of the cluster-mode sample against `state` once changed by `change`.
fn cluster_drift(change: impl FnOnce(&mut Value)) -> Run {
    let mut s = state(AWS);
    cluster_mode(&mut s);
    let g = cluster_generated(&s);
    change(&mut s);
    std::fs::write(g.state(), serde_json::to_string_pretty(&s).unwrap()).unwrap();
    infracle(&["drift", &g.intent(), &g.state()])
}

/// The zones are compared shard by shard: one shard whose two nodes now share a zone is found,
/// though the group as a whole is still in both.
#[test]
fn drift_reports_a_shard_whose_nodes_now_share_a_zone() {
    let run = cluster_drift(|s| {
        values(s, CACHE)["node_group_configuration"][1]["replica_availability_zones"] =
            json!(["ap-northeast-1a"]);
    });
    assert_eq!(
        findings(&run),
        vec!["error[DriftMismatch]: `ElasticacheReplicationGroupMain` differs from the state's `aws_elasticache_replication_group.main`: member zones: model [`[ap-northeast-1a, ap-northeast-1c] ×3`], state [`[ap-northeast-1a, ap-northeast-1c] ×2`, `[ap-northeast-1a]`]"],
        "{}",
        run.stdout
    );
}

#[test]
fn drift_reports_a_shard_added_to_the_group() {
    let run = cluster_drift(|s| {
        let v = values(s, CACHE);
        v["num_node_groups"] = json!(4);
        v["node_group_configuration"]
            .as_array_mut()
            .unwrap()
            .push(json!({
            "node_group_id": "0004", "primary_availability_zone": "ap-northeast-1c",
            "replica_availability_zones": ["ap-northeast-1a"], "replica_count": 1,
            "slots": "12288-16383", "primary_outpost_arn": "", "replica_outpost_arns": [] }));
    });
    assert!(
        run.stdout.contains("member zones: model [`[ap-northeast-1a, ap-northeast-1c] ×3`], state [`[ap-northeast-1a, ap-northeast-1c] ×4`]"),
        "{}",
        run.stdout
    );
}

#[test]
fn cluster_mode_without_node_group_configuration_leaves_open_where_its_nodes_are() {
    let mut s = state(AWS);
    cluster_mode(&mut s);
    values(&mut s, CACHE)["node_group_configuration"] = json!([]);
    set(&mut s, CACHE, "replicas_per_node_group", json!(0));
    let g = Generated::new(AWS_SAMPLE, &s);
    // A shard without a replica is a plain role of its one node.
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0001")
        .contains(r#"needs: 1, replication: "none""#));
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0001Node1")
        .contains("in: oneOf(ApNortheast1a, ApNortheast1c),"));
    assert!(g.text.contains(
        "node_group_configuration names no zone for node 1 of shard 0001, so the node is in one of ap-northeast-1a, ap-northeast-1c, and a check that"
    ));
    assert!(!g.text.contains("no switchover is written"));
}

#[test]
fn cluster_mode_reads_full_coverage_from_its_parameter_group() {
    let mut s = state(AWS);
    cluster_mode(&mut s);
    set(
        &mut s,
        CACHE,
        "parameter_group_name",
        json!("orders-cache-params"),
    );
    // Not in the state: read as `no`, with a note.
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g
        .text
        .contains("parameter group orders-cache-params is not in the state"));
    assert!(g
        .text
        .contains("const ElasticacheReplicationGroupMain: Role"));
    let group = |value: &str| {
        json!({ "mode": "managed", "type": "aws_elasticache_parameter_group", "name": "cache",
                "address": "aws_elasticache_parameter_group.cache", "provider_name": "registry.terraform.io/hashicorp/aws",
                "schema_version": 0,
                "values": { "name": "orders-cache-params", "region": "ap-northeast-1", "family": "redis7",
                            "parameter": [{ "name": "cluster-enabled", "value": "yes" },
                                          { "name": "cluster-require-full-coverage", "value": value }] } })
    };
    resources(&mut s).push(group("no"));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(!g.text.contains("is not in the state"));
    assert!(g
        .text
        .contains("const ElasticacheReplicationGroupMain: Role"));
    resources(&mut s).pop();
    resources(&mut s).push(group("yes"));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(!g.text.contains("const ElasticacheReplicationGroupMain"));
    assert!(g
        .text
        .contains("cluster-require-full-coverage yes is not modeled"));
    assert!(g.text.contains(
        "// not modeled: aws_elasticache_replication_group.main (aws_elasticache_replication_group)"
    ));
}

/// Shard 0001 down to 1,000 slots and 0002 up to 9,923; 0003 keeps 5,461.
fn uneven_slots(s: &mut Value) {
    let groups = &mut values(s, CACHE)["node_group_configuration"];
    groups[1]["slots"] = json!("0-999");
    groups[0]["slots"] = json!("1000-10922");
}

/// Uneven slots weigh each shard by its slots (docs/shares.md, P40), with a note that a share of
/// the slots is a share of the requests only when traffic is spread evenly.
#[test]
fn cluster_mode_weighs_unequal_slots_by_share() {
    let mut s = state(AWS);
    cluster_mode(&mut s);
    uneven_slots(&mut s);
    let g = cluster_generated(&s);
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0001")
        .contains("fulfils: [share(ElasticacheReplicationGroupMain, 1000)]"));
    assert!(g
        .decl("ElasticacheReplicationGroupMainShard0002")
        .contains("fulfils: [share(ElasticacheReplicationGroupMain, 9923)]"));
    assert!(g.text.contains(
        "each shard's share is its count of slots; a share of the slots is a share of the requests only when keys and traffic are spread evenly"
    ));
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    // A thousand slots moved from 0003 to 0002 are a difference; one slot is not.
    let groups = &mut values(&mut s, CACHE)["node_group_configuration"];
    groups[0]["slots"] = json!("1000-10923");
    groups[2]["slots"] = json!("10924-16383");
    std::fs::write(g.state(), serde_json::to_string_pretty(&s).unwrap()).unwrap();
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let groups = &mut values(&mut s, CACHE)["node_group_configuration"];
    groups[0]["slots"] = json!("1000-11922");
    groups[2]["slots"] = json!("11923-16383");
    std::fs::write(g.state(), serde_json::to_string_pretty(&s).unwrap()).unwrap();
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert!(
        run.stdout
            .contains("shares: model [60.6%, 33.3%, 6.1%], state [66.7%, 27.2%, 6.1%]"),
        "{}",
        run.stdout
    );
}

/// The import of even slots writes no `share`; a reshard that makes them uneven is a difference.
#[test]
fn drift_reports_slots_made_uneven() {
    let run = cluster_drift(uneven_slots);
    assert_eq!(
        findings(&run),
        vec!["error[DriftMismatch]: `ElasticacheReplicationGroupMain` differs from the state's `aws_elasticache_replication_group.main`: shares: model [33.3%, 33.3%, 33.3%], state [60.6%, 33.3%, 6.1%]"],
        "{}",
        run.stdout
    );
}

/// A `share` written by hand on a group whose slots are even is a difference too.
#[test]
fn drift_reports_a_share_the_even_slots_do_not_have() {
    let mut s = state(AWS);
    cluster_mode(&mut s);
    let g = cluster_generated(&s);
    let intent = std::fs::read_to_string(g.intent()).unwrap().replace(
        "override ElasticacheReplicationGroupMainShard0001 { switchover: 30s }",
        "override ElasticacheReplicationGroupMainShard0001 { switchover: 30s, fulfils: share(ElasticacheReplicationGroupMain, 2) }",
    );
    std::fs::write(g.intent(), intent).unwrap();
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert!(
        run.stdout
            .contains("shares: model [50%, 25%, 25%], state [33.3%, 33.3%, 33.3%]"),
        "{}",
        run.stdout
    );
}

#[test]
fn drift_reports_a_cache_whose_nodes_share_a_zone_on_its_member_zones() {
    let mut s = state(AWS);
    set(
        &mut s,
        CACHE,
        "preferred_cache_cluster_azs",
        json!(["ap-northeast-1a", "ap-northeast-1a"]),
    );
    let run = drift(AWS_SAMPLE, &s);
    assert_eq!(
        findings(&run),
        vec!["error[DriftMismatch]: `ElasticacheReplicationGroupMain` differs from the state's `aws_elasticache_replication_group.main`: member zones: model [`ap-northeast-1a`, `ap-northeast-1c`], state [`ap-northeast-1a`]; member attaches: model [`aws_subnet.private[\"a\"]`, `aws_subnet.private[\"c\"]`], state [`aws_subnet.private[\"a\"]`]"],
        "{}",
        run.stdout
    );
}

#[test]
fn drift_reports_the_type_of_a_cache_in_both_directions() {
    let mut s = state(AWS);
    set(&mut s, CACHE, "multi_az_enabled", json!(false));
    let run = drift(AWS_SAMPLE, &s);
    assert!(
        findings(&run) == vec!["error[DriftKind]: `ElasticacheReplicationGroupMain` extends `ElastiCacheMultiAz`, but the state's `aws_elasticache_replication_group.main` is a `Role`"],
        "{}",
        run.stdout
    );
    // A model generated without Multi-AZ, against the state with it.
    let g = Generated::new(AWS_SAMPLE, &s);
    let (_dir, base) = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, serde_json::to_string(&state(AWS)).unwrap()).unwrap();
        let path = path.display().to_string();
        (dir, path)
    };
    let run = infracle(&["drift", &g.intent(), &base]);
    assert!(
        run.stdout.contains("error[DriftKind]: `ElasticacheReplicationGroupMain` does not extend `ElastiCacheMultiAz`, but the state's `aws_elasticache_replication_group.main` is a `ElastiCacheMultiAz`"),
        "{}",
        run.stdout
    );
}

// ---- every variant ----------------------------------------------------------------------------

/// The changed states of the AWS pattern that still declare both roles.
fn aws_variants() -> Vec<(&'static str, Value)> {
    let mut out = vec![("base", state(AWS))];
    let mut add = |name, change: &dyn Fn(&mut Value)| {
        let mut s = state(AWS);
        change(&mut s);
        out.push((name, s));
    };
    add("reader removed", &|s| remove(s, READER));
    add("one zone", &|s| {
        set(s, READER, "availability_zone", json!("ap-northeast-1a"))
    });
    add("one cache node", &|s| {
        set(s, CACHE, "num_cache_clusters", json!(1))
    });
    add("no automatic failover", &|s| {
        set(s, CACHE, "automatic_failover_enabled", json!(false))
    });
    add("no multi-az", &|s| {
        set(s, CACHE, "multi_az_enabled", json!(false))
    });
    add("global", &|s| {
        set(s, CLUSTER, "global_cluster_identifier", json!("g"))
    });
    out
}

#[test]
fn the_hand_written_half_resolves_against_every_state_of_the_data_stores() {
    for (name, s) in aws_variants() {
        let run = Generated::new(AWS_SAMPLE, &s).verify();
        assert!(
            !run.stdout.contains("error[") && run.stdout.contains("survives("),
            "{name}:\n{}",
            run.stdout
        );
    }
    for (name, s) in gcp_variants() {
        let run = Generated::new(GCP_SAMPLE, &s).verify();
        assert!(
            !run.stdout.contains("error[") && run.stdout.contains("survives("),
            "{name}:\n{}",
            run.stdout
        );
    }
}

// ---- Memorystore ------------------------------------------------------------------------------

fn gcp_variants() -> Vec<(&'static str, Value)> {
    let mut basic = state(GCP);
    set(&mut basic, REDIS, "tier", json!("BASIC"));
    let mut replicas = state(GCP);
    set(&mut replicas, REDIS, "replica_count", json!(2));
    vec![
        ("base", state(GCP)),
        ("basic", basic),
        ("two replicas", replicas),
    ]
}

#[test]
fn a_standard_tier_instance_is_a_failover_role_of_its_primary_and_replica() {
    let g = Generated::new(GCP_SAMPLE, &state(GCP));
    assert_eq!(
        g.decl("RedisInstanceCache"),
        "const RedisInstanceCache: MemorystoreRedisStandardHa = { label: \
         \"google_redis_instance.cache\", needs: 1, switchover: 30s, replication: \"async\", \
         terraform: \"google_redis_instance.cache\" }"
    );
    assert_eq!(
        g.decl("RedisInstanceCachePrimary"),
        "const RedisInstanceCachePrimary: Component = { label: \"google_redis_instance.cache \
         (primary)\", type: \"cache\", in: AsiaNortheast1A, attaches: [NetworkApp], fulfils: \
         [primary(RedisInstanceCache)], account: GcpProjectPatternsSynthetic }"
    );
    assert!(g
        .decl("RedisInstanceCacheReplica")
        .contains("in: AsiaNortheast1C, attaches: [NetworkApp], fulfils: [RedisInstanceCache], account: GcpProjectPatternsSynthetic }"));
    assert!(g.text.contains("// note: google_redis_instance.cache: switchover 30s is Google's average unavailability during an automated repair, not an upper bound"));
    let run = g.verify();
    assert_eq!(verdict(&run, "survives(Api, LoseZoneA)"), "met  [up]");
}

#[test]
fn a_basic_tier_instance_is_a_plain_role_of_its_primary_and_loses_the_zone() {
    let (_, basic) = gcp_variants().remove(1);
    let g = Generated::new(GCP_SAMPLE, &basic);
    assert_eq!(
        g.decl("RedisInstanceCache"),
        "const RedisInstanceCache: Role = { label: \"google_redis_instance.cache\", needs: 1, \
         replication: \"none\", terraform: \"google_redis_instance.cache\" }"
    );
    assert!(g
        .decl("RedisInstanceCachePrimary")
        .contains("type: \"cache\", in: AsiaNortheast1A, attaches: [NetworkApp], fulfils: [RedisInstanceCache], account: GcpProjectPatternsSynthetic }"));
    assert!(!g.text.contains("RedisInstanceCacheReplica"));
    let run = g.verify();
    assert_eq!(verdict(&run, "survives(Api, LoseZoneA)"), "unmet  [down]");
    assert_eq!(verdict(&run, "survives(Api, LoseZoneC)"), "met  [up]");
}

/// `location_id` and `alternative_location_id` stay as they were at a failover. `current_location_id` is where the primary
/// is now.
#[test]
fn the_primary_of_a_memorystore_instance_is_where_it_serves_from_now() {
    let import = |now: Value, first: Value, second: Value| {
        let mut s = state(GCP);
        values(&mut s, REDIS)["current_location_id"] = now;
        values(&mut s, REDIS)["location_id"] = first;
        values(&mut s, REDIS)["alternative_location_id"] = second;
        Generated::new(GCP_SAMPLE, &s)
    };
    let zone = |letter: &str| json!(format!("asia-northeast1-{letter}"));
    let places = |g: &Generated| {
        ["Primary", "Replica"].map(|part| {
            let decl = g.decl(&format!("RedisInstanceCache{part}"));
            let place = decl.split(" in: ").nth(1).unwrap();
            place.split(", attaches").next().unwrap().to_string()
        })
    };
    const ONE: &str = "AsiaNortheast1A";
    const OTHER: &str = "AsiaNortheast1C";
    for now in [json!(null), json!(""), zone("a")] {
        assert_eq!(places(&import(now, zone("a"), zone("c"))), [ONE, OTHER]);
    }
    let moved = import(zone("c"), zone("a"), zone("c"));
    assert_eq!(places(&moved), [OTHER, ONE]);
    // With read replicas the primary may be in a third zone, and a node stays in each of the other two.
    let third = import(zone("b"), zone("a"), zone("c"));
    assert_eq!(places(&third), ["AsiaNortheast1B", ONE]);
    // Only the zone of the primary is there.
    let alone = import(zone("c"), json!(null), json!(null));
    assert_eq!(places(&alone)[0], OTHER);
    assert!(!places(&alone)[1].contains(OTHER), "{}", places(&alone)[1]);
    assert!(alone.text.contains("the state has no zone for the replica"));

    // The loss of the zone that the primary moved to takes the time of a failover.
    let recovers = |g: &Generated, lost: &str| {
        edit_intent(g, |t| {
            t + &format!(
                "\noverride {lost} {{ maxRepair: 1h }}\nconst Now: Service = {{ label: \"now\", requires: [RedisInstanceCache], rto: 5s }}\nconst Lost: Scenario = {{ label: \"lost\", fails: [{lost}] }}\nmeetsRto(Now, Lost)\n"
            )
        });
        let run = g.verify();
        verdict(&run, "meetsRto(Now, Lost)").starts_with("met")
    };
    let first = import(zone("a"), zone("a"), zone("c"));
    assert!(recovers(&first, OTHER));
    assert!(!recovers(&moved, OTHER));

    // A basic instance has one node, and its zone may be in either attribute.
    let mut s = gcp_variants().remove(1).1;
    values(&mut s, REDIS)["location_id"] = json!(null);
    values(&mut s, REDIS)["current_location_id"] = zone("c");
    let basic = Generated::new(GCP_SAMPLE, &s);
    assert!(basic
        .decl("RedisInstanceCachePrimary")
        .contains("in: AsiaNortheast1C,"));
}

#[test]
fn read_replicas_beyond_the_first_are_left_in_a_note() {
    let (_, replicas) = gcp_variants().remove(2);
    let g = Generated::new(GCP_SAMPLE, &replicas);
    assert!(g.text.contains(
        "// note: google_redis_instance.cache: 1 read replicas beyond the first are not modeled: the state does not give their zones"
    ));
}

#[test]
fn drift_reports_a_basic_tier_and_a_moved_replica() {
    let (_, basic) = gcp_variants().remove(1);
    let run = drift(GCP_SAMPLE, &basic);
    assert!(
        run.stdout.contains("error[DriftKind]: `RedisInstanceCache` extends `MemorystoreRedisStandardHa`, but the state's `google_redis_instance.cache` is a `Role`"),
        "{}",
        run.stdout
    );
    let mut moved = state(GCP);
    set(
        &mut moved,
        REDIS,
        "alternative_location_id",
        json!("asia-northeast1-b"),
    );
    let run = drift(GCP_SAMPLE, &moved);
    assert!(
        run.stdout.contains("error[DriftMismatch]: `RedisInstanceCache` differs from the state's `google_redis_instance.cache`: member zones: model [`asia-northeast1-a`, `asia-northeast1-c`], state [`asia-northeast1-a`, `asia-northeast1-b`]"),
        "{}",
        run.stdout
    );
}

// ---- the paths few states take ------------------------------------------------------------

#[test]
fn an_aurora_cluster_without_instances_is_a_role_with_no_member_and_no_guard() {
    let mut s = state(AWS);
    remove(&mut s, READER);
    remove(&mut s, WRITER);
    let g = Generated::new(AWS_SAMPLE, &s);
    assert_eq!(
        g.decl("RdsClusterMain"),
        "const RdsClusterMain: Role = { label: \"aws_rds_cluster.main\", needs: 1, terraform: \
         \"aws_rds_cluster.main\" }"
    );
    assert!(g.text.contains(
        "// note: aws_rds_cluster.main: the state has no instance of the cluster, so the role has no member"
    ));
}

/// A node whose zone the state does not hold may be in each zone of its subnet group. Multi-AZ keeps the nodes out of one
/// zone, so the loss of one leaves the last of them, which is in the region.
#[test]
fn cache_nodes_without_a_preferred_zone_are_in_one_of_the_zones_they_may_be_in() {
    let mut s = state(AWS);
    set(&mut s, CACHE, "preferred_cache_cluster_azs", json!([]));
    let g = Generated::new(AWS_SAMPLE, &s);
    const SUBNETS: &str = "attaches: [SubnetPrivateA, SubnetPrivateC]";
    const OPEN: &str = " in: oneOf(ApNortheast1a, ApNortheast1c),";
    let node = |g: &Generated, n: usize| {
        g.decl(&format!("ElasticacheReplicationGroupMainNode{n}"))
            .to_string()
    };
    let survives = |g: &Generated, zone: &str| {
        let run = g.verify();
        verdict(&run, &format!("survives(Orders, Lose{zone})")).starts_with("met")
    };
    assert!(
        node(&g, 1).contains(&format!("{OPEN} {SUBNETS}")),
        "{}",
        node(&g, 1)
    );
    assert!(
        node(&g, 2).contains(&format!("{OPEN} {SUBNETS}")),
        "{}",
        node(&g, 2)
    );
    let written = read(&g.dir.path().join("generated.infra"));
    let marks = "attaches: [uncertain(SubnetPrivateA), uncertain(SubnetPrivateC)]";
    assert_eq!(written.matches(marks).count(), 2, "{written}");
    for note in [
        "the state names no zone for node 1, so the node is in one of ap-northeast-1a, ap-northeast-1c, and a check that",
        "the state names no zone for node 2, so the node is in one of ap-northeast-1a, ap-northeast-1c, and a check that",
    ] {
        assert!(g.text.contains(note), "{}", g.text);
    }
    let role = |g: &Generated| g.decl("ElasticacheReplicationGroupMain").to_string();
    assert!(role(&g).contains(r#"apart: "zone""#));
    assert!(survives(&g, "A") && survives(&g, "C"));

    // Nothing keeps the nodes apart without Multi-AZ.
    set(&mut s, CACHE, "multi_az_enabled", json!(false));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(node(&g, 1).contains(OPEN) && node(&g, 2).contains(OPEN));
    assert!(!role(&g).contains("apart"));
    for zone in ["A", "C"] {
        let said = verdict(&g.verify(), &format!("survives(Orders, Lose{zone})")).to_string();
        assert!(
            said.starts_with("not decided (PlacementsDisagree"),
            "{said}"
        );
    }

    // With Multi-AZ, the second node is not in the one zone that is known. Of two more one may be, and not both.
    set(&mut s, CACHE, "multi_az_enabled", json!(true));
    set(
        &mut s,
        CACHE,
        "preferred_cache_cluster_azs",
        json!(["ap-northeast-1a"]),
    );
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(node(&g, 2).contains(" in: ApNortheast1c, attaches: [SubnetPrivateC]"));
    assert!(survives(&g, "A") && survives(&g, "C"));
    let apart = format!(
        "{}\noverride ElasticacheReplicationGroupMainNode2 {{ in: ApNortheast1a, attaches: [SubnetPrivateA] }}\n",
        read(Path::new(&g.intent()))
    );
    std::fs::write(g.intent(), apart).unwrap();
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert!(run.stdout.contains("ApartBroken"), "{}", run.stdout);
    set(&mut s, CACHE, "num_cache_clusters", json!(3));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(node(&g, 2).contains(OPEN));
    assert!(node(&g, 3).contains(OPEN));
    assert!(survives(&g, "A") && survives(&g, "C"));
}

/// The provider reads the zones of the nodes back into `node_group_configuration`, also for a group without shards.
/// `preferred_cache_cluster_azs` stays as the configuration wrote it.
#[test]
fn the_zones_of_a_cache_without_shards_are_those_the_provider_reads_back() {
    let group = |primary: &str, replicas: &[&str], count: usize| {
        let zone = |z: &&str| format!("ap-northeast-1{z}");
        let primary = if primary.is_empty() {
            String::new()
        } else {
            zone(&primary)
        };
        json!([{ "node_group_id": "0001", "slots": "", "replica_count": count, "primary_availability_zone": primary,
                 "replica_availability_zones": replicas.iter().map(zone).collect::<Vec<_>>(),
                 "primary_outpost_arn": "", "replica_outpost_arns": [] }])
    };
    let import = |failover: bool, asked: Value, held: Value| {
        let mut s = state(AWS);
        let v = values(&mut s, CACHE);
        v["multi_az_enabled"] = json!(false);
        v["automatic_failover_enabled"] = json!(failover);
        v["preferred_cache_cluster_azs"] = asked;
        v["num_node_groups"] = json!(1);
        v["node_group_configuration"] = held;
        Generated::new(AWS_SAMPLE, &s)
    };
    let node = |g: &Generated, n: usize| {
        let decl = g.decl(&format!("ElasticacheReplicationGroupMainNode{n}"));
        let place = decl.split(" in: ").nth(1).unwrap();
        place.split(", attaches").next().unwrap().to_string()
    };
    let survives = |g: &Generated, zone: &str| {
        let run = g.verify();
        verdict(&run, &format!("survives(Orders, Lose{zone})")).starts_with("met")
    };
    let both = || json!(["ap-northeast-1a", "ap-northeast-1c"]);

    let g = import(true, json!([]), group("a", &["c"], 1));
    assert_eq!(
        (node(&g, 1), node(&g, 2)),
        ("ApNortheast1a".into(), "ApNortheast1c".into())
    );
    assert!(survives(&g, "A"));
    // Both nodes are in one zone, whatever the configuration asked for.
    for asked in [json!([]), both()] {
        let g = import(true, asked, group("a", &["a"], 1));
        assert_eq!(
            (node(&g, 1), node(&g, 2)),
            ("ApNortheast1a".into(), "ApNortheast1a".into())
        );
        assert!(!survives(&g, "A"));
        assert!(survives(&g, "C"));
    }
    // A node that the block leaves out is where the configuration asked for it, else in one of those that it may be in.
    let g = import(true, both(), group("a", &[], 1));
    assert_eq!(
        (node(&g, 1), node(&g, 2)),
        ("ApNortheast1a".into(), "ApNortheast1c".into())
    );
    let g = import(true, json!([]), group("a", &[], 1));
    assert_eq!(
        (node(&g, 1), node(&g, 2)),
        (
            "ApNortheast1a".into(),
            "oneOf(ApNortheast1a, ApNortheast1c)".into()
        )
    );
    assert!(
        g.text.contains("the state names no zone for node 2"),
        "{}",
        g.text
    );

    // A model of nodes in two zones, and one from before the block was read, differ from a state that names one.
    let now = import(true, both(), group("a", &["a"], 1));
    let before = import(true, json!([]), json!([]));
    for (model, found) in [
        (
            import(true, both(), json!([])),
            "model [`ap-northeast-1a`, `ap-northeast-1c`], state [`ap-northeast-1a`]",
        ),
        (
            before,
            "model [`oneOf(ap-northeast-1a, ap-northeast-1c)`], state [`ap-northeast-1a`]",
        ),
    ] {
        let run = infracle(&["drift", &model.intent(), &now.state()]);
        assert!(
            run.stdout.contains(&format!("member zones: {found}")),
            "{}",
            run.stdout
        );
    }
}

/// Without automatic failover only the primary takes writes, and the state does not say which node that is.
#[test]
fn a_cache_without_failover_is_in_the_zone_of_any_node_that_may_be_the_primary() {
    let import = |primary: &str, replicas: Value| {
        let mut s = state(AWS);
        let v = values(&mut s, CACHE);
        v["automatic_failover_enabled"] = json!(false);
        v["multi_az_enabled"] = json!(false);
        v["num_cache_clusters"] = json!(2);
        v["preferred_cache_cluster_azs"] = Value::Null;
        v["node_group_configuration"] = json!([{ "node_group_id": "0001", "slots": "", "replica_count": 1,
            "primary_availability_zone": primary, "replica_availability_zones": replicas }]);
        Generated::new(AWS_SAMPLE, &s)
    };
    let survives = |g: &Generated, zone: &str| {
        let run = g.verify();
        let said = verdict(&run, &format!("survives(Orders, Lose{zone})"));
        let end = said.find("  ").or(said.find(" (")).unwrap_or(said.len());
        said[..end].to_string()
    };
    let intent = read(
        &repo_root()
            .join("samples")
            .join(AWS_SAMPLE)
            .join("intent.infra"),
    );
    let settle = |g: &Generated, fields: &str| {
        let own = match fields {
            "" => String::new(),
            _ => format!("\noverride ElasticacheReplicationGroupMainNode1 {{ {fields} }}\n"),
        };
        std::fs::write(g.intent(), format!("{intent}{own}")).unwrap();
        let run = infracle(&["drift", &g.intent(), &g.state()]);
        assert_eq!(
            run.stdout.matches("error[").count(),
            run.stdout.matches("error[Drift").count(),
            "{}",
            run.stdout
        );
        !run.stdout.contains("[Drift")
    };
    const DOUBT: &str = "does not say which node is the primary";

    let g = import("ap-northeast-1a", json!(["ap-northeast-1c"]));
    let node = g.decl("ElasticacheReplicationGroupMainNode1");
    assert!(
        node.contains("in: oneOf(ApNortheast1a, ApNortheast1c), attaches: ["),
        "{node}"
    );
    let written = read(&g.dir.path().join("generated.infra"));
    let both = "in: oneOf(ApNortheast1a, ApNortheast1c), attaches: [uncertain(SubnetPrivateA), uncertain(SubnetPrivateC)]";
    assert!(written.contains(both), "{written}");
    assert!(g.text.contains(DOUBT));
    assert!(settle(&g, ""));
    assert_eq!([survives(&g, "A"), survives(&g, "C")], ["not decided"; 2]);
    // Whoever knows the primary writes its zone and its subnet.
    assert!(settle(&g, "in: ApNortheast1c, attaches: [SubnetPrivateC]"));
    assert_eq!([survives(&g, "A"), survives(&g, "C")], ["met", "unmet"]);
    assert!(!settle(&g, "in: ApNortheast1c"));
    assert!(!settle(&g, "in: ApNortheast1"));
    assert!(!settle(&g, "in: ApNortheast1a, attaches: [SubnetPrivateC]"));

    // To know less than the state shows is no answer.
    assert!(!settle(&g, "in: oneOf(ApNortheast1)"));

    // A file from before the doubt was written says one zone, which nobody knew, or both.
    for old in [
        "in: ApNortheast1a, attaches: [SubnetPrivateA]",
        "in: [ApNortheast1a, ApNortheast1c], attaches: [uncertain(SubnetPrivateA), uncertain(SubnetPrivateC)]",
    ] {
        let path = g.dir.path().join("generated.infra");
        std::fs::write(path, written.replace(both, old)).unwrap();
        assert!(!settle(&g, ""));
    }

    // The zone of one node is not there: it may be in each of the subnet group.
    let g = import("ap-northeast-1a", json!([]));
    assert!(g
        .decl("ElasticacheReplicationGroupMainNode1")
        .contains("in: oneOf(ApNortheast1a, ApNortheast1c),"));
    assert!(g.text.contains(DOUBT));
    assert_eq!([survives(&g, "A"), survives(&g, "C")], ["not decided"; 2]);
    assert!(settle(&g, "in: ApNortheast1c, attaches: [SubnetPrivateC]"));

    // Where every node is in one zone, there is no doubt.
    let g = import("ap-northeast-1c", json!(["ap-northeast-1c"]));
    assert!(!g.text.contains(DOUBT));
    assert_eq!([survives(&g, "A"), survives(&g, "C")], ["met", "unmet"]);
    assert!(!settle(&g, "in: ApNortheast1a, attaches: [SubnetPrivateA]"));
}

/// `drift` takes the zone of the primary only where a node may be, and no flow counts on a subnet it may not be on.
#[test]
fn the_primary_of_a_cache_without_failover_is_in_a_zone_of_its_nodes() {
    let region = "ap-northeast-1";
    let made = |address: &str, mut values: Value| {
        let (kind, name) = address.split_once('.').unwrap();
        values["region"] = json!(region);
        json!({"address": address, "mode": "managed", "type": kind, "name": name,
               "provider_name": "registry.terraform.io/hashicorp/aws", "values": values})
    };
    // The subnets of the group, those of them that the state holds, and the zones of the replicas.
    let import = |named: &str, held: &str, replicas: &[&str]| {
        let zone = |z: &str| format!("{region}{z}");
        let ids: Vec<String> = named.chars().map(|z| format!("subnet-{z}")).collect();
        let mut all = vec![
            made(
                "aws_vpc.v",
                json!({"id": "vpc-9", "cidr_block": "10.0.0.0/16"}),
            ),
            made(
                "aws_elasticache_subnet_group.g",
                json!({"id": "g", "name": "g", "subnet_ids": ids}),
            ),
            made(
                "aws_instance.vm",
                json!({"id": "i-1", "subnet_id": "subnet-a", "availability_zone": zone("a"),
                                           "vpc_security_group_ids": []}),
            ),
            made(
                "aws_elasticache_replication_group.c",
                json!({
                "id": "c", "replication_group_id": "c", "engine": "redis", "automatic_failover_enabled": false,
                "multi_az_enabled": false, "num_cache_clusters": 2, "subnet_group_name": "g", "security_group_ids": [],
                "node_group_configuration": [{"node_group_id": "0001", "slots": "", "replica_count": 1,
                    "primary_availability_zone": zone("a"),
                    "replica_availability_zones": replicas.iter().map(|z| zone(z)).collect::<Vec<_>>()}]}),
            ),
        ];
        all.extend(held.chars().map(|z| {
            let values = json!({"id": format!("subnet-{z}"), "vpc_id": "vpc-9", "availability_zone": zone(&z.to_string())});
            made(&format!("aws_subnet.{z}"), values)
        }));
        let dir = tempfile::tempdir().unwrap();
        let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                           "values": {"root_module": {"resources": all}}});
        let path = dir.path().join("state.json");
        std::fs::write(&path, state.to_string()).unwrap();
        let run = infracle(&["import", "terraform", path.to_str().unwrap()]);
        assert_eq!(run.code, 0, "{}", run.stderr);
        std::fs::write(dir.path().join("generated.infra"), &run.stdout).unwrap();
        (dir, run.stdout)
    };
    let ask = |found: &(tempfile::TempDir, String), command: &str, intent: &str| {
        let zones: String = ["a", "c", "d", "e"]
            .iter()
            .filter(|z| !found.1.contains(&format!("const ApNortheast1{z}: Zone")))
            .map(|z| format!("const ApNortheast1{z}: Zone = {{ label: \"{region}{z}\", in: ApNortheast1 }}\n"))
            .collect();
        let path = found.0.path().join("intent.infra");
        std::fs::write(
            &path,
            format!("extends \"./generated.infra\"\n{zones}{intent}\n"),
        )
        .unwrap();
        let state = found.0.path().join("state.json");
        let mut args = vec![command, path.to_str().unwrap()];
        if command == "drift" {
            args.push(state.to_str().unwrap());
        }
        infracle(&args).stdout
    };
    let node = |fields: &str| format!("override ElasticacheReplicationGroupCNode1 {{ {fields} }}");
    let agrees = |found: &(tempfile::TempDir, String), fields: &str| {
        let said = ask(found, "drift", &node(fields));
        let errors = said.matches("error[").count();
        assert_eq!(errors, said.matches("error[Drift").count(), "{said}");
        !said.contains("[Drift")
    };
    let (in_c, in_d) = (
        "in: ApNortheast1c, attaches: [SubnetC]",
        "in: ApNortheast1d, attaches: [SubnetD]",
    );

    // Every node has its zone: the group has a subnet in 1d, and no node there.
    let found = import("acd", "acd", &["c"]);
    assert!(agrees(&found, in_c));
    assert!(!agrees(&found, in_d));
    // A zone without a subnet of the state.
    let bare = import("acd", "a", &["c"]);
    assert!(agrees(&bare, "in: ApNortheast1c, attaches: []"));
    assert!(!agrees(&bare, "in: ApNortheast1d, attaches: []"));

    // One node has none: it is in a zone of the group, or in any where the state does not show the whole group.
    let open = import("acd", "acd", &[]);
    assert!(agrees(&open, in_d));
    assert!(!agrees(&open, "in: ApNortheast1e, attaches: []"));
    let open = import("acdx", "acd", &[]);
    assert!(agrees(&open, "in: ApNortheast1e, attaches: []"));

    let flow =
        "const F: Flow = { label: \"f\", from: InstanceVm, to: ElasticacheReplicationGroupCNode1 }
const App: Service = { label: \"a\", requires: [F] }
const Lost: Scenario = { label: \"l\", fails: [ApNortheast1c] }
survives(App, Lost)";
    let said = ask(&found, "verify", flow);
    assert!(said.contains("error[NotAttached]"), "{said}");
    let said = ask(&found, "verify", &format!("{}\n{flow}", node(in_c)));
    assert!(said.contains("survives(App, Lost): unmet"), "{said}");
}

/// The block alone gives one node its zone and its type, and the nodes of a Multi-AZ group theirs.
#[test]
fn the_block_that_the_provider_reads_back_gives_the_types_of_a_cache() {
    let with = |count: usize, replicas: Value| {
        let mut s = state(AWS);
        let v = values(&mut s, CACHE);
        v["num_cache_clusters"] = json!(count);
        v["preferred_cache_cluster_azs"] = Value::Null;
        v["node_group_configuration"] = json!([{ "node_group_id": "0001", "slots": "", "replica_count": count - 1,
            "primary_availability_zone": "ap-northeast-1a", "replica_availability_zones": replicas }]);
        Generated::new(AWS_SAMPLE, &s)
    };
    let one = with(1, json!([]));
    let node = one.decl("ElasticacheReplicationGroupMainNode1");
    assert!(
        node.contains(": ElastiCacheSingleAz = ") && node.contains("in: ApNortheast1a"),
        "{node}"
    );
    for (zone, survives) in [("ap-northeast-1c", "met"), ("ap-northeast-1a", "unmet")] {
        let two = with(2, json!([zone]));
        assert!(two
            .decl("ElasticacheReplicationGroupMain")
            .contains(": ElastiCacheMultiAz = "));
        let run = two.verify();
        assert!(
            verdict(&run, "survives(Orders, LoseA)").starts_with(survives),
            "{zone}: {}{}",
            run.stdout,
            run.stderr
        );
    }
}

/// One node with no zone is a cache in each zone of its subnet group, not an `ElastiCacheSingleAz`, which must be in
/// a zone: the generated file checks with no `ConstraintViolation` (since P29, A5).
#[test]
fn a_single_node_without_a_preferred_zone_is_a_cache_in_one_of_the_zones_it_may_be_in() {
    let mut s = state(AWS);
    set(&mut s, CACHE, "num_cache_clusters", json!(1));
    set(&mut s, CACHE, "preferred_cache_cluster_azs", json!([]));
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(g.decl("ElasticacheReplicationGroupMainNode1").starts_with(
        "const ElasticacheReplicationGroupMainNode1: Component = { label: \"aws_elasticache_replication_group.main (node1)\", type: \"cache\", in: oneOf(ApNortheast1a, ApNortheast1c),"
    ));
    let run = infracle(&["check", &g.intent()]);
    assert!(
        !run.stdout.contains("ConstraintViolation"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

/// The security groups of a cluster and of a replication group are compared on their members
/// when the model checks `resistsCompromise`.
#[test]
fn drift_compares_the_security_groups_of_the_members_when_the_model_checks_compromise() {
    let g = Generated::new(AWS_SAMPLE, &state(AWS));
    let mut intent = read(Path::new(&g.intent()));
    intent.push_str("\nresistsCompromise(RdsClusterInstanceMainWriter, 1)\n");
    std::fs::write(g.intent(), intent).unwrap();
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    assert_eq!(findings(&run), Vec::<&str>::new(), "{}", run.stdout);

    let mut s = state(AWS);
    set(
        &mut s,
        CLUSTER,
        "vpc_security_group_ids",
        json!(["ihcyvlhm"]),
    );
    set(&mut s, CACHE, "security_group_ids", json!(["zu4zy2ra"]));
    std::fs::write(g.state(), serde_json::to_string(&s).unwrap()).unwrap();
    let run = infracle(&["drift", &g.intent(), &g.state()]);
    // An Aurora instance has an address and compares its own; the nodes of a cache have none and
    // are compared at the role, as the parts of a Multi-AZ RDS are.
    assert_eq!(
        findings(&run),
        vec![
            "error[DriftMismatch]: `RdsClusterInstanceMainReader` differs from the state's `aws_rds_cluster_instance.main[\"reader\"]`: guardedBy: model [`aws_security_group.db`], state [`aws_security_group.cache`]",
            "error[DriftMismatch]: `RdsClusterInstanceMainWriter` differs from the state's `aws_rds_cluster_instance.main[\"writer\"]`: guardedBy: model [`aws_security_group.db`], state [`aws_security_group.cache`]",
            "error[DriftMismatch]: `ElasticacheReplicationGroupMain` differs from the state's `aws_elasticache_replication_group.main`: member guardedBy: model [`aws_security_group.cache`], state [`aws_security_group.db`]",
        ],
        "{}",
        run.stdout
    );
}

#[test]
fn an_aurora_instance_without_its_cluster_is_listed_as_not_modeled() {
    let mut s = state(AWS);
    remove(&mut s, "aws_rds_cluster.main");
    let g = Generated::new(AWS_SAMPLE, &s);
    for address in [READER, WRITER] {
        let line = format!("// not modeled: {address} (aws_rds_cluster_instance)");
        assert!(g.text.contains(&line), "{line}\n{}", g.text);
        assert!(
            g.text.contains(&format!(
                "// note: {address}: the state holds no aws_rds_cluster it belongs to"
            )),
            "{}",
            g.text
        );
    }
    assert!(!g.text.contains("RdsCluster"), "{}", g.text);
}

/// Rewrites the hand-written half beside `g` with `edit`.
fn edit_intent(g: &Generated, edit: impl Fn(String) -> String) {
    let path = g.dir.path().join("intent.infra");
    std::fs::write(&path, edit(read(&path))).unwrap();
}

#[test]
fn lag_backups_and_corruption_written_for_a_store_resolve_after_it_loses_its_replicas() {
    // What an intent writes on a replicated store: a lag bound, backups, a corrupting scenario.
    // A state where the store has no replica any more must still resolve: the backups and the
    // scenario keep their meaning, and the lag bound is only unused.
    let aws_lines = "\nconst Snap: Component = { label: \"aurora backups\", type: \"s3\", backupInterval: 24h, \
         retention: 7d, maxRestore: 30m, in: ApNortheast1, backsUp: RdsClusterMain }\n\
         const BadMigration: Scenario = { label: \"bad migration\", maxDetection: 1h, corrupts: [RdsClusterMain] }\n";
    for (name, s) in aws_variants() {
        let g = Generated::new(AWS_SAMPLE, &s);
        edit_intent(&g, |t| {
            t.replace(
                "override ElasticacheReplicationGroupMain { switchover: 30s }",
                "override ElasticacheReplicationGroupMain { switchover: 30s, maxLag: 1s }",
            ) + aws_lines
        });
        let run = g.verify();
        assert!(
            !run.stdout.contains("error[") && run.stdout.contains("survives("),
            "{name}:\n{}",
            run.stdout
        );
    }
    for (name, s) in gcp_variants() {
        let g = Generated::new(GCP_SAMPLE, &s);
        edit_intent(&g, |t| t + "\noverride RedisInstanceCache { maxLag: 1s }\n");
        let run = g.verify();
        assert!(
            !run.stdout.contains("error[") && run.stdout.contains("survives("),
            "{name}:\n{}",
            run.stdout
        );
    }
    // Where the bound has no effect, a warning says so.
    let mut one = state(AWS);
    set(&mut one, CACHE, "num_cache_clusters", json!(1));
    let g = Generated::new(AWS_SAMPLE, &one);
    edit_intent(&g, |t| {
        t.replace("{ switchover: 30s }", "{ switchover: 30s, maxLag: 1s }")
    });
    let run = g.verify();
    assert!(
        run.stdout.contains("warning[UnusedMaxLag]"),
        "{}",
        run.stdout
    );
}

#[test]
fn clusters_of_one_identifier_in_two_regions_keep_their_own_instances() {
    // An Aurora global database: the secondary cluster in another region often reuses the
    // identifier.
    let mut s = state(AWS);
    let cluster = resources(&mut s)
        .iter()
        .find(|r| r["address"] == "aws_rds_cluster.main")
        .unwrap()
        .clone();
    let instance = resources(&mut s)
        .iter()
        .find(|r| r["address"] == WRITER)
        .unwrap()
        .clone();
    let mut secondary = cluster.clone();
    secondary["address"] = json!("aws_rds_cluster.secondary");
    secondary["name"] = json!("secondary");
    secondary["values"]["region"] = json!("us-east-1");
    let mut far = instance.clone();
    far["address"] = json!("aws_rds_cluster_instance.secondary");
    far["name"] = json!("secondary");
    far["index"] = Value::Null;
    far["values"]["region"] = json!("us-east-1");
    far["values"]["availability_zone"] = json!("us-east-1a");
    resources(&mut s).extend([secondary, far]);
    let g = Generated::new(AWS_SAMPLE, &s);
    assert!(
        g.decl("RdsClusterInstanceSecondary")
            .contains("fulfils: [RdsClusterSecondary]"),
        "{}",
        g.text
    );
    for member in [
        "RdsClusterInstanceMainReader",
        "RdsClusterInstanceMainWriter",
    ] {
        assert!(
            !g.decl(member).contains("RdsClusterSecondary"),
            "{}",
            g.decl(member)
        );
    }
}
