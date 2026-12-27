//! Generated tables of managed policies and predefined roles, and the rows P48 adds
//! (docs/managed-templates.md), through the binary: each Decision is checked on an edit of the
//! P45 patterns that changes its answer. The checks of `prototype/permissions/templates/` give the
//! verdicts; these give the declarations and notes.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const AWS: &str = "prototype/terraform/patterns/aws-iam-escalation/state.json";
const GCP: &str = "prototype/terraform/patterns/gcp-iam-escalation/state.json";
const PROJECT: &str = "patterns-synthetic";
const ATK: &str = "serviceAccount:reports@patterns-synthetic.iam.gserviceaccount.com";

fn state_at(path: &str) -> Value {
    let text = std::fs::read_to_string(repo_root().join(path)).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn import_of(state: &Value) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
    let run = infracle(&["import", "terraform", &path.display().to_string()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    unmarked(&path.display().to_string(), &run.stdout)
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap()
}

fn values<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    &mut resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))["values"]
}

/// Adds a resource, or a data source when `address` starts with `data.`.
fn add(state: &mut Value, address: &str, values: Value) {
    let data = address.starts_with("data.");
    let rest = address.strip_prefix("data.").unwrap_or(address);
    let (tf_type, name) = rest.split_once('.').unwrap();
    resources(state).push(json!({
        "address": address, "mode": if data { "data" } else { "managed" }, "type": tf_type,
        "name": name, "schema_version": 0, "values": values
    }));
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

/// The `allow` list of a permission set, as written.
fn allow_of(out: &str, name: &str) -> String {
    let line = out
        .lines()
        .find(|l| l.starts_with(&format!("const {name}: PermissionSet = {{")))
        .unwrap_or_else(|| panic!("no set {name} in\n{out}"));
    let from = line.find("allow: [").unwrap() + "allow: [".len();
    let mut depth = 1;
    let rest = &line[from..];
    let end = rest
        .char_indices()
        .find(|(_, c)| {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            depth == 0
        })
        .unwrap()
        .0;
    rest[..end].to_string()
}

fn has_note(out: &str, part: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with("// note: ") && l.contains(part))
}

fn insights_attached(arn: &str) -> String {
    let mut state = state_at(AWS);
    values(&mut state, "aws_iam_role_policy_attachment.insights")["policy_arn"] = json!(arn);
    import_of(&state)
}

// ---- AWS managed policies (Decisions 1 to 5) ----------------------------------------------

#[test]
fn a_policy_of_the_guide_is_read_whole_with_its_version_and_date() {
    // Decision 2: every policy of the guide, not 14 picked by hand.
    let out = insights_attached("arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy");
    assert_eq!(allow_of(&out, "IamRoleInsights"), "", "{out}");
    // Decision 4: the version, its edit time and the fetch date, here and on the first line.
    assert!(
        has_note(
            &out,
            "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy is read as v6 (edited March 04, 2026, \
             19:12 UTC) of the table of managed policies fetched 2026-12-21"
        ),
        "{out}"
    );
    assert!(out
        .lines()
        .next()
        .unwrap()
        .ends_with("read with the AWS managed policies fetched 2026-12-21"));
}

#[test]
fn a_state_that_reads_no_table_names_none_on_its_first_line() {
    let mut state = state_at(AWS);
    resources(&mut state).retain(|r| {
        !r["type"]
            .as_str()
            .unwrap()
            .starts_with("aws_iam_role_policy_attachment")
    });
    let out = import_of(&state);
    assert!(!out.lines().next().unwrap().contains("read with"), "{out}");
}

#[test]
fn another_partition_is_any_with_a_note_naming_it() {
    // Decision 3: the table is the aws partition's.
    let out = insights_attached("arn:aws-cn:iam::aws:policy/AmazonEKS_CNI_Policy");
    assert!(
        allow_of(&out, "IamRoleInsights").contains("any(\"*\")"),
        "{out}"
    );
    assert!(
        has_note(&out, "no page gives the document in aws-cn"),
        "{out}"
    );
}

#[test]
fn a_name_at_another_path_is_any_with_a_note_naming_the_path() {
    // Decision 5: the ARN is matched with its path.
    let out = insights_attached("arn:aws:iam::aws:policy/AWSLambdaSQSQueueExecutionRole");
    assert!(
        allow_of(&out, "IamRoleInsights").contains("any(\"*\")"),
        "{out}"
    );
    assert!(
        has_note(
            &out,
            "the table has the name at another path: \
             arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole"
        ),
        "{out}"
    );
}

#[test]
fn the_states_copy_of_a_managed_policy_wins_over_the_table() {
    // Decision 4: data "aws_iam_policy" holds the document AWS returned.
    let arn = "arn:aws:iam::aws:policy/AdministratorAccess";
    let mut state = state_at(AWS);
    add(
        &mut state,
        "data.aws_iam_policy.admin",
        json!({"arn": arn, "name": "AdministratorAccess", "policy": doc(json!([
            {"Effect": "Allow", "Action": "sqs:ReceiveMessage",
             "Resource": "arn:aws:sqs:ap-northeast-1:111111111111:jobs"}
        ]))}),
    );
    let out = import_of(&state);
    assert_eq!(
        allow_of(&out, "IamRoleAdmin"),
        "read(SqsQueueJobs)",
        "{out}"
    );
    assert!(
        has_note(
            &out,
            "the state's is read, and the table's version is not the attached one"
        ),
        "{out}"
    );
    // The data source is no customer policy of its own.
    assert!(!out.contains("DataAwsIamPolicy"), "{out}");
}

// ---- the AWS rows (Decisions 10, 11, 14) ----------------------------------------------------

fn batch_policy(statements: Value) -> String {
    let mut state = state_at(AWS);
    values(&mut state, "aws_iam_role_policy.batch")["policy"] = json!(doc(statements));
    import_of(&state)
}

#[test]
fn an_association_writes_an_instance_and_an_automation_gives_nothing() {
    let out = batch_policy(json!([
        {"Effect": "Allow", "Action": ["ssm:CreateAssociation", "ssm:StartAutomationExecution"],
         "Resource": "*"}
    ]));
    assert!(
        allow_of(&out, "IamRoleBatch").contains("write(InstanceApp)"),
        "{out}"
    );
    assert!(!has_note(&out, "ssm:StartAutomationExecution"), "{out}");
}

#[test]
fn a_restore_makes_a_copy_and_a_deny_of_some_snapshots_denies_nothing() {
    // docs/data-policies.md, Decision 10 (P50d), changes Decision 11's option (c): a restore makes
    // the copy's set, and reads nothing on its own.
    let copy = |out: &str| {
        out.lines()
            .find(|l| l.starts_with("const DbInstanceOrdersCopy: "))
            .is_some_and(|l| {
                l.contains("allow: [read(DbInstanceOrders)]") && l.contains("IamRoleBatch")
            })
    };
    let restore = json!({"Effect": "Allow", "Action": "rds:RestoreDBInstanceFromDBSnapshot",
                         "Resource": "*"});
    let out = batch_policy(json!([restore]));
    assert_eq!(allow_of(&out, "IamRoleBatch"), "", "{out}");
    assert!(copy(&out), "{out}");
    // An Allow on one snapshot name covers some snapshot of the database.
    let out = batch_policy(json!([{"Effect": "Allow",
        "Action": "rds:RestoreDBInstanceFromDBSnapshot",
        "Resource": "arn:aws:rds:ap-northeast-1:111111111111:snapshot:nightly"}]));
    assert!(copy(&out), "{out}");
    // A Deny of one snapshot name does not cover every snapshot: no deny of the copy.
    let out = batch_policy(json!([
        restore,
        {"Effect": "Deny", "Action": "rds:*",
         "Resource": "arn:aws:rds:ap-northeast-1:111111111111:snapshot:nightly"}
    ]));
    let denies = |l: &str| l.contains("IamRolePolicyBatch: ") && l.contains("deny: [");
    assert!(copy(&out) && !out.lines().any(denies), "{out}");
}

#[test]
fn the_data_api_acts_on_clusters_only() {
    // Decision 11: rds-data's only resource type is cluster (Decision 10).
    let out = batch_policy(json!([
        {"Effect": "Allow", "Action": "rds-data:ExecuteStatement", "Resource": "*"}
    ]));
    assert!(
        !allow_of(&out, "IamRoleBatch").contains("DbInstanceOrders"),
        "{out}"
    );
    // On an Aurora cluster it reads and writes.
    let mut state = state_at("prototype/terraform/patterns/aws-ecs-aurora-redis/state.json");
    add(
        &mut state,
        "aws_iam_role.app",
        json!({"arn": "arn:aws:iam::111111111111:role/app", "name": "app", "id": "app",
               "assume_role_policy": doc(json!([]))}),
    );
    add(
        &mut state,
        "aws_iam_role_policy.app",
        json!({"name": "app", "role": "app", "id": "app:app", "policy": doc(json!([
            {"Effect": "Allow", "Action": "rds-data:ExecuteStatement", "Resource": "*"}
        ]))}),
    );
    // P50d, Decision 10: only with a secret the caller may read.
    let out = import_of(&state);
    assert_eq!(allow_of(&out, "IamRoleApp"), "", "{out}");
    values(&mut state, "aws_iam_role_policy.app")["policy"] = json!(doc(json!([
        {"Effect": "Allow", "Action": ["rds-data:ExecuteStatement",
                                       "secretsmanager:GetSecretValue"], "Resource": "*"}
    ])));
    let out = import_of(&state);
    assert_eq!(
        allow_of(&out, "IamRoleApp"),
        "read(RdsClusterMain, RdsClusterMainMasterSecret), write(RdsClusterMain)",
        "{out}"
    );
}

// ---- GCP predefined and custom roles (Decisions 6 to 9) ----------------------------------

fn gcp_with_role(role: &str) -> Value {
    let mut state = state_at(GCP);
    values(&mut state, "google_project_iam_member.reports_logs")["role"] = json!(role);
    state
}

#[test]
fn a_role_the_data_does_not_list_holds_every_permission_with_a_note() {
    // Decision 7.
    let out = import_of(&gcp_with_role("roles/notARole.inTheData"));
    let allow = allow_of(&out, "ServiceAccountReports");
    assert!(
        allow.contains("delete(") && allow.contains("SqlDatabaseInstanceOrders"),
        "{out}"
    );
    assert!(
        has_note(
            &out,
            "roles/notARole.inTheData is not in the data of predefined roles (fetched 2026-12-21)"
        ),
        "{out}"
    );
}

#[test]
fn a_disabled_custom_role_gives_nothing_and_a_data_role_is_read() {
    // Decision 8: a custom role by its stage; a role a data source gives by its permissions.
    let custom = format!("projects/{PROJECT}/roles/sqlDeleter");
    let mut state = gcp_with_role(&custom);
    add(
        &mut state,
        "google_project_iam_custom_role.deleter",
        json!({"id": custom, "name": custom, "role_id": "sqlDeleter", "project": PROJECT,
               "permissions": ["cloudsql.instances.delete"], "stage": "DISABLED",
               "deleted": false}),
    );
    let out = import_of(&state);
    assert_eq!(allow_of(&out, "ServiceAccountReports"), "", "{out}");
    assert!(has_note(&out, "is disabled"), "{out}");

    let mut state = gcp_with_role("roles/custom.fromData");
    add(
        &mut state,
        "data.google_iam_role.data",
        json!({"name": "roles/custom.fromData", "stage": "GA",
               "included_permissions": ["cloudsql.instances.delete"]}),
    );
    let out = import_of(&state);
    assert_eq!(
        allow_of(&out, "ServiceAccountReports"),
        "delete(SqlDatabaseInstanceOrders)",
        "{out}"
    );
}

#[test]
fn a_legacy_basic_role_carries_a_note() {
    // Decision 9.
    let out = import_of(&gcp_with_role("roles/viewer"));
    assert!(
        has_note(&out, "roles/viewer is a legacy basic role"),
        "{out}"
    );
}

// ---- the GCP rows (Decisions 12 to 14) ------------------------------------------------------

#[test]
fn a_custom_role_editor_grants_its_members() {
    // Decision 12: iam.roles.update.
    let custom = format!("projects/{PROJECT}/roles/publisher");
    let mut state = gcp_with_role("roles/iam.roleAdmin");
    values(&mut state, "google_pubsub_topic_iam_member.jobs_app")["role"] = json!(custom);
    add(
        &mut state,
        "google_project_iam_custom_role.publisher",
        json!({"id": custom, "name": custom, "role_id": "publisher", "project": PROJECT,
               "permissions": ["pubsub.topics.publish"], "stage": "GA", "deleted": false}),
    );
    let out = import_of(&state);
    assert!(
        allow_of(&out, "ServiceAccountReports").contains("grant(ServiceAccountApp)"),
        "{out}"
    );
}

#[test]
fn deployment_manager_acts_as_the_apis_agent_unless_a_binding_removed_its_editor() {
    // Decision 12: the agent holds roles/editor by default.
    let out = import_of(&gcp_with_role("roles/deploymentmanager.editor"));
    assert!(
        allow_of(&out, "ServiceAccountReports")
            .contains("assume(IdentityCloudservicesPatternsSynthetic)"),
        "{out}"
    );
    assert!(
        allow_of(&out, "IdentityCloudservicesPatternsSynthetic")
            .contains("delete(CloudRunV2ServiceWorker, InstanceApp, PubsubTopicJobs, SqlDatabaseInstanceOrders)"),
        "{out}"
    );
    assert!(
        has_note(&out, "its email needs the number of patterns-synthetic"),
        "{out}"
    );
    // An authoritative binding of roles/editor that does not name it took the default away.
    let mut state = gcp_with_role("roles/deploymentmanager.editor");
    add(
        &mut state,
        "google_project_iam_binding.editors",
        json!({"project": PROJECT, "role": "roles/editor", "members": ["user:eve@example.com"],
               "condition": []}),
    );
    let out = import_of(&state);
    assert_eq!(
        allow_of(&out, "IdentityCloudservicesPatternsSynthetic"),
        "",
        "{out}"
    );
    // With the project's number, a grant to the agent's email is the agent's.
    let mut state = gcp_with_role("roles/deploymentmanager.editor");
    add(
        &mut state,
        "google_project.p",
        json!({"project_id": PROJECT, "number": "123456789012", "name": PROJECT}),
    );
    add(
        &mut state,
        "google_project_iam_binding.editors",
        json!({"project": PROJECT, "role": "roles/editor",
               "members": ["serviceAccount:123456789012@cloudservices.gserviceaccount.com"],
               "condition": []}),
    );
    let out = import_of(&state);
    assert!(
        allow_of(&out, "IdentityCloudservicesPatternsSynthetic").contains("delete("),
        "{out}"
    );
    assert!(!has_note(&out, "its email needs the number"), "{out}");
}

#[test]
fn an_iam_database_login_reads_and_writes_unless_the_users_leave_the_member_out() {
    // Decision 13.
    let out = import_of(&gcp_with_role("roles/cloudsql.instanceUser"));
    let allow = allow_of(&out, "ServiceAccountReports");
    assert!(
        allow.contains("read(SqlDatabaseInstanceOrders)")
            && allow.contains("write(SqlDatabaseInstanceOrders)"),
        "{out}"
    );
    let user = |name: &str, kind: &str| json!({"name": name, "instance": "orders", "project": PROJECT, "type": kind});
    let mut state = gcp_with_role("roles/cloudsql.instanceUser");
    add(
        &mut state,
        "google_sql_user.other",
        user("eve@example.com", "CLOUD_IAM_USER"),
    );
    let out = import_of(&state);
    assert_eq!(allow_of(&out, "ServiceAccountReports"), "", "{out}");
    // The member's own database user, by the PostgreSQL name of a service account.
    let mut state = gcp_with_role("roles/cloudsql.instanceUser");
    add(
        &mut state,
        "google_sql_user.reports",
        user(
            ATK.strip_prefix("serviceAccount:")
                .unwrap()
                .strip_suffix(".gserviceaccount.com")
                .unwrap(),
            "CLOUD_IAM_SERVICE_ACCOUNT",
        ),
    );
    let out = import_of(&state);
    assert!(
        allow_of(&out, "ServiceAccountReports").contains("read(SqlDatabaseInstanceOrders)"),
        "{out}"
    );
    // A group user may hold any member.
    let mut state = gcp_with_role("roles/cloudsql.instanceUser");
    add(
        &mut state,
        "google_sql_user.group",
        user("dba@example.com", "CLOUD_IAM_GROUP"),
    );
    let out = import_of(&state);
    assert!(
        allow_of(&out, "ServiceAccountReports").contains("read(SqlDatabaseInstanceOrders)"),
        "{out}"
    );
}

#[test]
fn a_group_member_keeps_an_iam_database_login() {
    // A member that is not one principal may hold a listed user: no narrowing.
    let mut state = gcp_with_role("roles/cloudsql.instanceUser");
    values(&mut state, "google_project_iam_member.reports_logs")["member"] =
        json!("group:dbas@example.com");
    add(
        &mut state,
        "google_sql_user.other",
        json!({"name": "eve@example.com", "instance": "orders", "project": PROJECT,
               "type": "CLOUD_IAM_USER"}),
    );
    let out = import_of(&state);
    let line = out
        .lines()
        .find(|l| l.contains("label: \"group:dbas@example.com\""))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(line.contains("read(SqlDatabaseInstanceOrders)"), "{out}");
}

// ---- the paths of copies, cluster rows, undelete and policies (Decisions 10 to 12) -------

fn batch_on_instance(volume: Option<&str>, statements: Value) -> String {
    let mut state = state_at(AWS);
    if let Some(v) = volume {
        values(&mut state, "aws_instance.app")["root_block_device"] = json!([{"volume_id": v}]);
    }
    values(&mut state, "aws_iam_role_policy.batch")["policy"] = json!(doc(statements));
    import_of(&state)
}

#[test]
fn a_snapshot_of_a_volume_reads_its_instance() {
    let vol = |id: &str| format!("arn:aws:ec2:ap-northeast-1:111111111111:volume/{id}");
    let create = |resource: &str| json!([{"Effect": "Allow", "Action": "ec2:CreateSnapshot", "Resource": resource}]);
    // The state gives the instance's volume: a snapshot of it reads the instance.
    let out = batch_on_instance(Some("vol-1"), create(&vol("vol-1")));
    assert!(
        allow_of(&out, "IamRoleBatch").contains("read(InstanceApp)"),
        "{out}"
    );
    assert!(!has_note(&out, "the volumes of aws_instance.app"), "{out}");
    // Another volume is not the instance's.
    let out = batch_on_instance(Some("vol-1"), create(&vol("vol-2")));
    assert!(
        !allow_of(&out, "IamRoleBatch").contains("InstanceApp"),
        "{out}"
    );
    // Without the volumes, any volume may be the instance's, with a note.
    let out = batch_on_instance(None, create(&vol("vol-2")));
    assert!(
        allow_of(&out, "IamRoleBatch").contains("read(InstanceApp)"),
        "{out}"
    );
    assert!(
        has_note(&out, "the volumes of aws_instance.app are not in the state"),
        "{out}"
    );
    // Sharing a snapshot: any snapshot of the region.
    let out = batch_on_instance(
        Some("vol-1"),
        json!([{"Effect": "Allow", "Action": "ec2:ModifySnapshotAttribute",
                "Resource": "arn:aws:ec2:ap-northeast-1::snapshot/snap-1"}]),
    );
    assert!(
        allow_of(&out, "IamRoleBatch").contains("read(InstanceApp)"),
        "{out}"
    );
}

#[test]
fn a_deny_of_copies_binds_only_when_it_covers_every_one() {
    // Decision 11: read is reached by the instance's own rows (rds-db:connect, denied apart)
    // and by the restore rows, whose copies are its snapshots and backups.
    let deny = |resources: Value| {
        let out = batch_policy(json!([
            {"Effect": "Allow", "Action": ["rds:*", "rds-db:connect"], "Resource": "*"},
            {"Effect": "Deny", "Action": "rds-db:connect", "Resource": "*"},
            {"Effect": "Deny", "Action": "rds:*", "Resource": resources}
        ]));
        let line = out
            .lines()
            .find(|l| l.starts_with("const IamRolePolicyBatch:"))
            .unwrap()
            .to_string();
        let denied = line.split("deny: [").nth(1).unwrap_or("").to_string();
        (denied.contains("read(DbInstanceOrders)"), out)
    };
    let (read, out) = deny(json!("*"));
    assert!(read, "{out}");
    // The database alone: its snapshots and backups stay open to a restore.
    let (read, out) = deny(json!("arn:aws:rds:ap-northeast-1:111111111111:db:orders"));
    assert!(!read, "{out}");
    // The database and every copy of it.
    let (read, out) = deny(json!([
        "arn:aws:rds:ap-northeast-1:111111111111:db:orders",
        "arn:aws:rds:ap-northeast-1:111111111111:snapshot:*",
        "arn:aws:rds:ap-northeast-1:111111111111:cluster-snapshot:*",
        "arn:aws:rds:ap-northeast-1:111111111111:auto-backup:*"
    ]));
    assert!(read, "{out}");
}

#[test]
fn an_allow_of_a_cluster_action_gives_nothing_on_an_instance() {
    // Decision 10: rds:DeleteDBCluster takes a cluster.
    let out = batch_policy(json!([
        {"Effect": "Allow", "Action": "rds:DeleteDBCluster", "Resource": "*"}
    ]));
    assert!(
        !allow_of(&out, "IamRoleBatch").contains("DbInstanceOrders"),
        "{out}"
    );
}

#[test]
fn undeleting_a_custom_role_grants_its_members() {
    // Decision 12: iam.roles.undelete restores a deleted role's bindings.
    let target = format!("projects/{PROJECT}/roles/publisher");
    let undeleter = format!("projects/{PROJECT}/roles/undeleter");
    for (deleted, grants) in [(true, true), (false, false)] {
        let mut state = gcp_with_role(&undeleter);
        values(&mut state, "google_pubsub_topic_iam_member.jobs_app")["role"] = json!(target);
        add(
            &mut state,
            "google_project_iam_custom_role.publisher",
            json!({"id": target, "name": target, "role_id": "publisher", "project": PROJECT,
                   "permissions": ["pubsub.topics.publish"], "stage": "GA",
                   "deleted": deleted}),
        );
        add(
            &mut state,
            "google_project_iam_custom_role.undeleter",
            json!({"id": undeleter, "name": undeleter, "role_id": "undeleter",
                   "project": PROJECT, "permissions": ["iam.roles.undelete"], "stage": "GA",
                   "deleted": false}),
        );
        let out = import_of(&state);
        assert_eq!(
            allow_of(&out, "ServiceAccountReports").contains("grant(ServiceAccountApp)"),
            grants,
            "deleted {deleted}: {out}"
        );
    }
}

#[test]
fn an_authoritative_policy_without_the_agent_removes_its_editor() {
    // Decision 12: google_project_iam_policy is authoritative for every role it binds.
    let mut state = gcp_with_role("roles/deploymentmanager.editor");
    let policy = json!({"bindings": [
        {"role": "roles/editor", "members": ["user:eve@example.com"]}
    ]});
    add(
        &mut state,
        "google_project_iam_policy.project",
        json!({"project": PROJECT, "policy_data": policy.to_string()}),
    );
    let out = import_of(&state);
    assert_eq!(
        allow_of(&out, "IdentityCloudservicesPatternsSynthetic"),
        "",
        "{out}"
    );
    assert!(
        has_note(&out, "an authoritative binding of roles/editor"),
        "{out}"
    );
}
