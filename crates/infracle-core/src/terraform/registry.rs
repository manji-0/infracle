//! The mappings, one entry per Terraform resource type (docs/terraform.md, Mapping table). The table
//! is the one place that says what the generator does with a type. A type that is not in it is
//! not modeled. Adding a type is adding an entry and its rule.

use super::alloydb;
use super::build::{base_name, camel, require, BuildError, Ids, Pass};
use super::cloudflare;
use super::compute_aws::{self, may_hold};
use super::compute_gcp;
use super::datastores;
use super::gcp;
use super::gcp_peering;
use super::hybrid::{self, Taken};
use super::position::{Listed, Rest};
use super::prefixes;
use super::skeleton::{
    Field, Fulfil, Identity, Place, Preset, Proof, RouteEntry, RouteKey, Target, Ty, UnreadZone,
    Wrap,
};
use super::state::{Address, Attrs, Resource};
use super::stores;
use super::tgw::{self, V4};
use std::collections::BTreeSet;
use std::rc::Rc;

/// What a mapping does with the resources of its type.
#[derive(Clone, Copy)]
pub(super) enum Disposition {
    /// Writes declarations: the rule runs once for each resource of the type.
    Declares(Rule),
    /// Read by the rule of another type and written into its declarations: a route table into
    /// the subnets that use it. No declaration of its own, and not listed as not modeled.
    Folded,
    /// Not a failure point of its own. No declaration, and not listed as not modeled.
    Ignored,
}

pub(super) type Rule = fn(&Resource, &mut Pass<'_>) -> Result<(), BuildError>;

pub(super) struct Mapping {
    pub tf_type: &'static str,
    pub disposition: Disposition,
}

const fn declares(tf_type: &'static str, rule: Rule) -> Mapping {
    Mapping {
        tf_type,
        disposition: Disposition::Declares(rule),
    }
}

const fn folded(tf_type: &'static str) -> Mapping {
    Mapping {
        tf_type,
        disposition: Disposition::Folded,
    }
}

const fn ignored(tf_type: &'static str) -> Mapping {
    Mapping {
        tf_type,
        disposition: Disposition::Ignored,
    }
}

/// The rules run in this order, so it is the order of the declarations in the file.
pub(super) const MAPPINGS: &[Mapping] = &[
    declares("aws_vpc", vpc),
    declares("aws_subnet", subnet),
    // The route tables, the routes and the associations are the `routes` of the subnets.
    folded("aws_route_table"),
    folded("aws_route"),
    folded("aws_route_table_association"),
    // The far side of the VPN gateways, and the customer gateways in it. After the subnets, whose
    // routes name the destinations behind it.
    declares("aws_vpn_gateway", hybrid::vpn_gateway),
    declares("aws_customer_gateway", hybrid::customer_gateway),
    // An attachment says which VPC a gateway is attached to; a propagation, which route tables
    // would carry its routes, which a note says.
    folded("aws_vpn_gateway_attachment"),
    folded("aws_vpn_gateway_route_propagation"),
    declares("aws_internet_gateway", internet_gateway),
    declares("aws_nat_gateway", nat_gateway),
    // The address of a NAT gateway does not fail apart from the gateway.
    ignored("aws_eip"),
    declares("aws_vpn_connection", hybrid::vpn_connection),
    // The static routes of a connection are listed in the connection.
    folded("aws_vpn_connection_route"),
    declares("aws_dx_connection", hybrid::direct_connect),
    // These say which gateway a dedicated line reaches. A transit interface ends on a Transit
    // Gateway: a note says so.
    folded("aws_dx_private_virtual_interface"),
    folded("aws_dx_transit_virtual_interface"),
    folded("aws_dx_gateway"),
    folded("aws_dx_gateway_association"),
    declares("aws_vpc_peering_connection", hybrid::peering),
    // The peering's declaration is the accepter's too.
    folded("aws_vpc_peering_connection_accepter"),
    declares("aws_ec2_transit_gateway", hybrid::transit_gateway),
    // The attachments are the subnets a Transit Gateway attaches to. Its own route tables are
    // not read: while the state has any, no route names the Transit Gateway.
    folded("aws_ec2_transit_gateway_vpc_attachment"),
    folded("aws_ec2_transit_gateway_route_table"),
    folded("aws_ec2_transit_gateway_route"),
    folded("aws_ec2_transit_gateway_route_table_association"),
    folded("aws_ec2_transit_gateway_route_table_propagation"),
    declares("aws_lb_target_group", target_group),
    // An attachment makes the instance fulfil the target group.
    folded("aws_lb_target_group_attachment"),
    declares("aws_instance", instance),
    declares("aws_lb", load_balancer),
    // A listener does not fail apart from its load balancer. Its `forward` actions are the
    // load balancer's `forwardsTo` (security.rs); a listener rule is not in the table and stays
    // not modeled, as the prototype has it.
    folded("aws_lb_listener"),
    declares("aws_db_instance", db_instance),
    // The subnet group gives a database the subnets it attaches to.
    folded("aws_db_subnet_group"),
    // A security group is a `Firewall`, and its rules in the three forms its `allows`. They are
    // read after every mapping (security.rs): their declarations go after every other.
    folded("aws_security_group"),
    folded("aws_security_group_rule"),
    folded("aws_vpc_security_group_ingress_rule"),
    // What API Gateway calls (channels/apis.rs): a channel for each kind of authorization of an API, and a VPC link.
    // One of an API that delivers to nothing of the state is listed as not modeled.
    folded("aws_api_gateway_rest_api"),
    folded("aws_api_gateway_rest_api_policy"),
    folded("aws_api_gateway_rest_api_put"),
    folded("aws_api_gateway_method"),
    folded("aws_api_gateway_integration"),
    folded("aws_api_gateway_authorizer"),
    folded("aws_api_gateway_vpc_link"),
    folded("aws_apigatewayv2_api"),
    folded("aws_apigatewayv2_route"),
    folded("aws_apigatewayv2_integration"),
    folded("aws_apigatewayv2_authorizer"),
    folded("aws_apigatewayv2_stage"),
    folded("aws_apigatewayv2_vpc_link"),
    // ---- Google Cloud (T3) ----
    declares("google_compute_network", gcp::network),
    declares("google_compute_subnetwork", gcp::subnetwork),
    // Each network has one of its own; the link is that of the first.
    declares("google_compute_network_peering", gcp_peering::peering),
    folded("google_compute_network_peering_routes_config"),
    // The routes of a network decide whether its subnetworks and instances reach the Internet.
    folded("google_compute_route"),
    declares("google_compute_router_nat", gcp::router_nat),
    // A NAT's router gives its network and region.
    folded("google_compute_router"),
    declares("google_compute_backend_service", gcp::backend_service),
    declares(
        "google_compute_region_backend_service",
        gcp::backend_service,
    ),
    // An unmanaged group makes its instances fulfil the backend services that send to it. The
    // instances of a managed group are not in the state: a note says so, and the group is a component
    // of its own, for the permission checks (P51c). A template is read into the group that uses it.
    folded("google_compute_instance_group"),
    declares("google_compute_instance", gcp::instance),
    declares(
        "google_compute_global_forwarding_rule",
        gcp::forwarding_rule,
    ),
    declares("google_compute_forwarding_rule", gcp::forwarding_rule),
    // A proxy and a URL map lead from a forwarding rule to its backend services.
    folded("google_compute_target_http_proxy"),
    folded("google_compute_target_https_proxy"),
    folded("google_compute_region_target_http_proxy"),
    folded("google_compute_region_target_https_proxy"),
    folded("google_compute_url_map"),
    folded("google_compute_region_url_map"),
    declares("google_sql_database_instance", gcp::sql_instance),
    // ---- managed data stores (docs/terraform.md, T5), after the databases of T1 and T3 ----
    // An Aurora cluster declares its instances as its members; a replication group, its nodes
    // from its own attributes and the subnets of its subnet group.
    declares("aws_rds_cluster", datastores::aurora),
    declares("aws_rds_cluster_instance", datastores::cluster_instance),
    declares("aws_elasticache_replication_group", datastores::elasticache),
    folded("aws_elasticache_subnet_group"),
    declares("google_redis_instance", datastores::memorystore),
    declares("google_alloydb_instance", alloydb::instance),
    // Its cluster gives the network, the region and the key.
    folded("google_alloydb_cluster"),
    // Read for who may log in (iam_gcp/alloydb.rs).
    folded("google_alloydb_user"),
    // ---- the compute that runs as a role (docs/compute-roles.md, Decision 1) ----
    declares("aws_ecs_service", compute_aws::component),
    declares("aws_ecs_express_gateway_service", compute_aws::component),
    declares("aws_ecs_task_definition", compute_aws::component),
    declares("aws_autoscaling_group", compute_aws::component),
    declares("aws_codebuild_project", compute_aws::component),
    declares("aws_cloudformation_stack", compute_aws::component),
    declares("aws_glue_job", compute_aws::component),
    declares("aws_batch_job_definition", compute_aws::component),
    declares("aws_sfn_state_machine", compute_aws::component),
    declares("aws_eks_cluster", compute_aws::component),
    declares("aws_eks_node_group", compute_aws::component),
    declares(
        "google_compute_instance_group_manager",
        compute_gcp::component,
    ),
    declares(
        "google_compute_region_instance_group_manager",
        compute_gcp::component,
    ),
    declares("google_cloud_run_v2_job", compute_gcp::component),
    declares("google_composer_environment", compute_gcp::component),
    declares("google_container_cluster", compute_gcp::component),
    declares("google_container_node_pool", compute_gcp::component),
    // ---- the stores only the permission checks read (docs/data-policies.md, Decision 1) ----
    declares("aws_s3_bucket", stores::aws),
    declares("aws_dynamodb_table", stores::aws),
    declares("aws_secretsmanager_secret", stores::aws),
    declares("aws_kms_key", stores::aws),
    declares("aws_ecr_repository", stores::aws),
    declares("aws_ecrpublic_repository", stores::aws),
    declares("google_storage_bucket", stores::gcs),
    // After the buckets, one of which fulfils it.
    declares("google_compute_backend_bucket", gcp::backend_bucket),
    declares("google_secret_manager_secret", stores::google_secret),
    declares(
        "google_secret_manager_regional_secret",
        stores::google_secret,
    ),
    declares("google_kms_crypto_key", stores::google_key),
    declares(
        "google_artifact_registry_repository",
        stores::google_repository,
    ),
    // A firewall rule that allows is a `Firewall`; one that denies, is disabled or is for egress
    // is a note or nothing. They are read after every mapping (security.rs).
    folded("google_compute_firewall"),
    // The peering to the service producer's VPC, which the state does not have: a Cloud SQL
    // instance attaches to the network itself.
    ignored("google_service_networking_connection"),
    // These do not fail apart from what uses them.
    ignored("google_compute_health_check"),
    ignored("google_compute_region_health_check"),
    ignored("google_compute_global_address"),
    ignored("google_compute_address"),
    // ---- Cloudflare (docs/cloudflare.md, C2) ----
    declares("cloudflare_zone", cloudflare::zone),
    // The plan is read from the zone.
    ignored("cloudflare_zone_subscription"),
    declares("cloudflare_load_balancer", cloudflare::load_balancer),
    // A pool's origins are the members of the load balancers that use it.
    folded("cloudflare_load_balancer_pool"),
    // Only whether a pool has a monitor is read.
    ignored("cloudflare_load_balancer_monitor"),
    declares("cloudflare_dns_record", cloudflare::dns_record),
    declares("cloudflare_r2_bucket", cloudflare::r2_bucket),
    // ---- queues, topics and functions (docs/compromise.md, S3b) ----
    // A channel, a function and what reads them are written together, once every mapping has
    // declared what it declares (channels.rs); the IAM resources and the policies are read for
    // who may send.
    folded("aws_sqs_queue"),
    folded("aws_sqs_queue_policy"),
    folded("aws_sqs_queue_redrive_policy"),
    folded("aws_sns_topic"),
    folded("aws_sns_topic_policy"),
    folded("aws_sns_topic_subscription"),
    folded("aws_lambda_function"),
    folded("aws_lambda_event_source_mapping"),
    folded("aws_iam_role"),
    folded("aws_iam_role_policy"),
    folded("aws_iam_role_policy_attachment"),
    folded("aws_iam_policy"),
    folded("aws_iam_instance_profile"),
    // ---- Pub/Sub, Cloud Run and functions (docs/compromise.md, S3c) ----
    // A topic, a service, a function and what reads them are written together after S3b
    // (pubsub.rs); a subscription is folded into its topic, and the grants, the custom roles and
    // the service accounts are read for who may publish and who pulls.
    folded("google_pubsub_topic"),
    folded("google_pubsub_subscription"),
    folded("google_pubsub_topic_iam_member"),
    folded("google_pubsub_topic_iam_binding"),
    folded("google_pubsub_topic_iam_policy"),
    folded("google_pubsub_subscription_iam_member"),
    folded("google_pubsub_subscription_iam_binding"),
    folded("google_project_iam_member"),
    folded("google_project_iam_binding"),
    folded("google_project_iam_custom_role"),
    // A custom role of an organization, and a role whose permissions a data source gives
    // (docs/managed-templates.md, Decision 8).
    folded("google_organization_iam_custom_role"),
    folded("google_iam_role"),
    folded("google_service_account"),
    folded("google_cloud_run_v2_service"),
    folded("google_cloudfunctions2_function"),
    // ---- permission sets (docs/iam-import.md, P45) ----
    // A role, a user and a service account are sets, written after every other declaration
    // (iam_sets.rs); a group is folded into its members, and the policies, the memberships and
    // the grants into the sets they give to. The types S3b and S3c already fold are above.
    folded("aws_iam_user"),
    folded("aws_iam_user_policy"),
    folded("aws_iam_user_policy_attachment"),
    folded("aws_iam_group"),
    folded("aws_iam_group_policy"),
    folded("aws_iam_group_policy_attachment"),
    folded("aws_iam_user_group_membership"),
    folded("aws_iam_group_membership"),
    // ---- P50: the policies of the stores and the functions (docs/data-policies.md, Decisions 3, 4
    // and 8) ----
    // Read into the sets and the guardrails; one whose component the import does not declare is
    // listed as not modeled by the reading (iam_aws/resource.rs).
    folded("aws_s3_bucket_policy"),
    folded("aws_s3_bucket_public_access_block"),
    folded("aws_s3_account_public_access_block"),
    folded("aws_s3_bucket_ownership_controls"),
    folded("aws_s3_bucket_acl"),
    // What is written to a bucket reaches another one (code.rs).
    folded("aws_s3_bucket_replication_configuration"),
    // So does what a service copies (copies.rs).
    folded("aws_datasync_task"),
    folded("aws_datasync_location_s3"),
    folded("aws_datasync_location_object_storage"),
    folded("aws_datasync_location_azure_blob"),
    folded("aws_datasync_location_efs"),
    folded("aws_datasync_location_fsx_lustre_file_system"),
    folded("aws_datasync_location_fsx_ontap_file_system"),
    folded("aws_datasync_location_fsx_openzfs_file_system"),
    folded("aws_datasync_location_fsx_windows_file_system"),
    folded("aws_datasync_location_hdfs"),
    folded("aws_datasync_location_nfs"),
    folded("aws_datasync_location_smb"),
    folded("google_storage_transfer_job"),
    // Who empties a bucket whose name somebody then takes (bucket_names.rs).
    folded("aws_s3_bucket_versioning"),
    folded("aws_s3_bucket_lifecycle_configuration"),
    folded("aws_s3control_access_grant"),
    folded("aws_dynamodb_resource_policy"),
    folded("aws_secretsmanager_secret_policy"),
    folded("aws_secretsmanager_secret_version"),
    folded("aws_secretsmanager_secret_rotation"),
    folded("aws_iam_access_key"),
    folded("aws_iam_user_login_profile"),
    folded("aws_kms_key_policy"),
    folded("aws_ecr_repository_policy"),
    folded("aws_ecr_registry_policy"),
    folded("aws_ecrpublic_repository_policy"),
    // Where the images of a repository come from (images.rs).
    folded("aws_ecr_replication_configuration"),
    folded("aws_ecr_pull_through_cache_rule"),
    // It takes a tag from its image.
    folded("aws_ecr_lifecycle_policy"),
    // They change neither who may push nor what a tag names.
    ignored("aws_ecr_registry_scanning_configuration"),
    ignored("aws_ecr_pull_time_update_exclusion"),
    ignored("aws_ecr_account_setting"),
    folded("aws_kms_grant"),
    folded("aws_kms_replica_key"),
    folded("aws_lambda_permission"),
    // A channel, where the function is in the state (channels/calls.rs).
    folded("aws_lambda_function_url"),
    folded("aws_lambda_resource_policy"),
    folded("aws_codebuild_resource_policy"),
    // The lists of a bucket (iam_gcp/storage.rs).
    folded("google_storage_bucket_acl"),
    folded("google_storage_bucket_access_control"),
    // ---- P53: the guardrails of an AWS organization (docs/guardrail-import.md) ----
    // The organization's structure is written as `Account`s; its SCPs and RCPs as guardrails.
    // A policy of another type is listed as not modeled by the reading (iam_aws/org.rs).
    folded("aws_organizations_organization"),
    folded("aws_organizations_organizational_unit"),
    folded("aws_organizations_account"),
    folded("aws_organizations_policy"),
    folded("aws_organizations_policy_attachment"),
    folded("aws_organizations_resource_policy"),
    folded("aws_organizations_policies_for_target"),
    // A GCP deny policy: one guardrail per rule the import reads.
    folded("google_iam_deny_policy"),
    // ---- P46: read where they were left silent (docs/iam-import.md, P46) ----
    // One policy attached to lists of roles, users and groups; read as one attachment each.
    folded("aws_iam_policy_attachment"),
    // The `_iam_policy` types of the resources whose `_iam_member` and `_iam_binding` are read.
    folded("google_cloud_run_v2_service_iam_policy"),
    folded("google_cloudfunctions2_function_iam_policy"),
    folded("google_compute_instance_iam_policy"),
    // A project: only its `number` is read, for a grant that names the project by number.
    folded("google_project"),
    folded("google_project_iam_policy"),
    folded("google_service_account_iam_member"),
    folded("google_service_account_iam_binding"),
    folded("google_service_account_iam_policy"),
    folded("google_pubsub_subscription_iam_policy"),
    folded("google_cloud_run_v2_service_iam_member"),
    folded("google_cloud_run_v2_service_iam_binding"),
    folded("google_cloud_run_service_iam_member"),
    folded("google_cloud_run_service_iam_binding"),
    folded("google_cloud_run_service_iam_policy"),
    folded("google_cloud_run_v2_job_iam_member"),
    folded("google_cloud_run_v2_job_iam_binding"),
    folded("google_cloud_run_v2_job_iam_policy"),
    folded("google_cloudfunctions2_function_iam_member"),
    folded("google_cloudfunctions2_function_iam_binding"),
    folded("google_compute_instance_iam_member"),
    folded("google_compute_instance_iam_binding"),
    folded("google_storage_bucket_iam_member"),
    folded("google_storage_bucket_iam_binding"),
    folded("google_storage_bucket_iam_policy"),
    folded("google_storage_managed_folder_iam_member"),
    folded("google_storage_managed_folder_iam_binding"),
    folded("google_storage_managed_folder_iam_policy"),
    // ---- P50e: Secret Manager and Cloud KMS (docs/data-policies.md, Decision 12) ----
    // A version is folded into its secret or its key, and a ring into its keys.
    folded("google_kms_key_ring"),
    folded("data.google_secret_manager_secret"),
    folded("data.google_secret_manager_regional_secret"),
    folded("google_secret_manager_secret_version"),
    folded("google_secret_manager_secret_version_access"),
    folded("google_secret_manager_regional_secret_version"),
    folded("google_secret_manager_regional_secret_version_access"),
    folded("google_secret_manager_regional_secret_managed_rotation"),
    // Read for what a secret unlocks (secrets.rs).
    folded("google_sql_user"),
    folded("google_service_account_key"),
    folded("google_storage_hmac_key"),
    folded("google_secret_manager_secret_iam_member"),
    folded("google_secret_manager_secret_iam_binding"),
    folded("google_secret_manager_secret_iam_policy"),
    folded("google_secret_manager_regional_secret_iam_member"),
    folded("google_secret_manager_regional_secret_iam_binding"),
    folded("google_secret_manager_regional_secret_iam_policy"),
    folded("google_kms_crypto_key_iam_member"),
    folded("google_kms_crypto_key_iam_binding"),
    folded("google_kms_crypto_key_iam_policy"),
    folded("google_artifact_registry_repository_iam_member"),
    folded("google_artifact_registry_repository_iam_binding"),
    folded("google_artifact_registry_repository_iam_policy"),
    folded("google_kms_key_ring_iam_member"),
    folded("google_kms_key_ring_iam_binding"),
    folded("google_kms_key_ring_iam_policy"),
];

pub(super) fn mapping_of(tf_type: &str) -> Option<&'static Mapping> {
    MAPPINGS.iter().find(|m| m.tf_type == tf_type)
}

fn vpc(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let region = p.region(r)?;
    p.declare(r, Ty::Preset(Preset::Vpc), vec![Field::In(vec![region])]);
    Ok(())
}

fn subnet(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let zone = p.zone(r, require(r, "availability_zone")?)?;
    let mut fields = vec![Field::In(vec![zone])];
    if let Some(vpc) = p.resolve(r, "vpc_id", "aws_vpc") {
        fields.push(Field::PartOf(vpc.address.clone()));
    } else if let Some(id) = r.attrs.text("vpc_id") {
        let region = p.region(r)?;
        fields.push(p.part_of_foreign(
            id,
            "OutsideVpc",
            Preset::Vpc,
            vec![Field::In(vec![region])],
        ));
    }
    let mut entries = routes_of(r, p);
    let leads = |e: &RouteEntry| e.drop || !e.hops.is_empty();
    let mut unread: Vec<RouteEntry> = Vec::new();
    if !entries
        .iter()
        .any(|e| e.key == RouteKey::Default && leads(e))
    {
        unread.extend(unread_default(r, p));
    }
    unread.extend(by_unread_gateways(r, p));
    // These come after a key without a hop, which is one that the state does not prove, and take its place.
    entries.extend(unread);
    if !entries.is_empty() {
        fields.push(Field::Routes(entries));
    }
    p.declare(r, Ty::Preset(Preset::Subnet), fields);
    Ok(())
}

/// What the state shows of the default route of a subnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DefaultRoute<'a> {
    /// Where it goes, or that there is none.
    Shown,
    Unread,
    /// It goes to this internet gateway, which the state does not hold.
    Gateway(&'a str),
    /// It goes to this NAT gateway, which the state does not hold: what is in the subnet has no public address.
    Nat(&'a str),
    /// It goes to this one, of which the state may not show where it sends that on.
    Onward(Onward, &'a str),
}

/// What sends the traffic of a VPC on to where its own configuration says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Onward {
    TransitGateway,
    CoreNetwork,
    NetworkInterface,
    VpnGateway,
    /// Of a firewall, which hands back to the subnet of the endpoint what it lets through.
    Endpoint,
    CarrierGateway,
    LocalGateway,
    OdbNetwork,
}

impl Onward {
    /// What the route `r` goes to by, with its id. One attribute names an internet gateway, a virtual private gateway and
    /// an endpoint.
    fn of(r: &Attrs) -> Option<(Onward, &str)> {
        const BY: [(&str, &str, Onward); 9] = [
            ("gateway_id", "vgw-", Onward::VpnGateway),
            ("gateway_id", "vpce-", Onward::Endpoint),
            ("transit_gateway_id", "", Onward::TransitGateway),
            ("network_interface_id", "", Onward::NetworkInterface),
            ("vpc_endpoint_id", "", Onward::Endpoint),
            ("core_network_arn", "", Onward::CoreNetwork),
            ("carrier_gateway_id", "", Onward::CarrierGateway),
            ("local_gateway_id", "", Onward::LocalGateway),
            ("odb_network_arn", "", Onward::OdbNetwork),
        ];
        let to = route_of(r).1?;
        let mut all = BY.iter();
        let is_it = |(by, prefix, _): &&(&str, &str, Onward)| {
            r.text(by) == Some(to) && to.starts_with(prefix)
        };
        all.find(is_it).map(|(.., kind)| (*kind, to))
    }

    /// The type of its declaration, its word in the name, and the start of its id.
    fn declared_as(self) -> (Ty, &'static str, &'static str) {
        let gateway = Ty::Preset(Preset::TransitGateway);
        match self {
            Onward::TransitGateway => (gateway, "TransitGateway", "tgw-"),
            Onward::CoreNetwork => (Ty::Component, "CoreNetwork", "core-network-"),
            Onward::NetworkInterface => (Ty::Component, "NetworkInterface", "eni-"),
            Onward::VpnGateway => (Ty::Component, "VpnGateway", "vgw-"),
            Onward::Endpoint => (Ty::Component, "Endpoint", "vpce-"),
            Onward::CarrierGateway => (Ty::Component, "CarrierGateway", "cagw-"),
            Onward::LocalGateway => (Ty::Component, "LocalGateway", "lgw-"),
            Onward::OdbNetwork => (Ty::Component, "OdbNetwork", "odbnet_"),
        }
    }

    /// Whether it connects VPCs to each other.
    fn is_hub(self) -> bool {
        matches!(self, Onward::TransitGateway | Onward::CoreNetwork)
    }
}

/// What the state holds of `id`, an id or an ARN that ends with one.
fn held<'a>(ids: &Ids<'a>, id: &str) -> Option<&'a Resource> {
    let own = id.rsplit('/').next().unwrap_or(id);
    ids.by_id(id).or_else(|| ids.by_id(own))
}

/// That the state does not show where `id` sends on, for a note.
fn not_shown(ids: &Ids<'_>, id: &str) -> String {
    match held(ids, id) {
        Some(r) => format!("the state does not show where {} sends on", r.address),
        None => format!("the state does not hold {id}"),
    }
}

/// Whether `subnet` may be public for all that the state shows: it does not say where the default route of the subnet goes,
/// or it goes to an internet gateway that the state does not hold.
pub(super) fn may_be_public(ids: &Ids<'_>, subnet: &Resource) -> bool {
    match default_route(ids, subnet) {
        DefaultRoute::Unread | DefaultRoute::Gateway(_) => true,
        // The machines behind a firewall keep their public addresses where it is between them and an internet gateway.
        DefaultRoute::Onward(Onward::Endpoint, id) => {
            let on = subnets_of_endpoint(ids, id);
            let may_lead_out = |s: &&str| {
                let Some(s) = ids.by_id(s).filter(|s| s.tf_type == "aws_subnet") else {
                    return true;
                };
                match default_route(ids, s) {
                    DefaultRoute::Nat(_) => false,
                    DefaultRoute::Shown => routes_from(ids, s).iter().any(|r| {
                        let (to, target) = route_of(r);
                        let target = target.and_then(|t| ids.by_id(t));
                        to.text == "0.0.0.0/0"
                            && target.is_some_and(|t| t.tf_type == "aws_internet_gateway")
                    }),
                    DefaultRoute::Onward(kind, _) => kind == Onward::Endpoint,
                    DefaultRoute::Unread | DefaultRoute::Gateway(_) => true,
                }
            };
            on.is_empty() || on.iter().any(may_lead_out)
        }
        DefaultRoute::Shown | DefaultRoute::Nat(_) | DefaultRoute::Onward(..) => false,
    }
}

/// The ids of the subnets that the endpoint `id` is in, where the state shows them. That of a Network Firewall is an
/// attribute of the firewall alone.
fn subnets_of_endpoint<'a>(ids: &Ids<'a>, id: &str) -> Vec<&'a str> {
    if let Some(endpoint) = ids.by_id(id) {
        return endpoint.attrs.texts("subnet_ids");
    }
    let firewalls = ids.of_type("aws_networkfirewall_firewall").iter();
    let status = firewalls.flat_map(|f| f.attrs.blocks("firewall_status"));
    let synced = status.flat_map(|s| s.blocks("sync_states"));
    let links = synced.flat_map(|s| s.blocks("attachment"));
    links
        .filter(|a| a.text("endpoint_id") == Some(id))
        .filter_map(|a| a.text("subnet_id"))
        .collect()
}

/// The default route of a subnet whose table the state does not show: `uncertain(...)` through each NAT gateway of its
/// VPC, unless the route names an internet gateway, and through the internet gateway of its VPC, which is declared by
/// the VPC where the state does not hold it (docs/terraform.md, Routes that the state does not settle). Says so.
fn unread_default(subnet: &Resource, p: &mut Pass<'_>) -> Option<RouteEntry> {
    let ids = p.ids;
    let vpc = subnet.attrs.text("vpc_id");
    let mut hops: Vec<Identity> = Vec::new();
    let mut may_add: Vec<Address> = Vec::new();
    let named = match default_route(ids, subnet) {
        DefaultRoute::Shown => return None,
        DefaultRoute::Gateway(id) => Some(id),
        DefaultRoute::Unread => None,
        DefaultRoute::Nat(id) => return Some(by_outside_nat(subnet, id, p)),
        DefaultRoute::Onward(kind, id) => {
            let is_open = hybrid::taken_by(p, subnet, id) == Taken::Unread;
            return is_open.then(|| by_onward(subnet, kind, id, p));
        }
    };
    if named.is_none() {
        let may_carry = |n: &&&Resource| {
            let on = n.attrs.text("subnet_id");
            let place = on.and_then(|id| ids.by_id(id)).unwrap_or(n);
            let placed = on.is_some() || n.attrs.text("vpc_id").is_some();
            placed
                && (on.is_none() || on != subnet.id())
                && n.attrs.text("region") == subnet.attrs.text("region")
                && (place.attrs.text("vpc_id").is_none() || place.attrs.text("vpc_id") == vpc)
        };
        let nats = ids.of_type("aws_nat_gateway").iter().filter(may_carry);
        // A private one is no way to the Internet of its own. Who knows that the route goes there may write it.
        let is_private = |n: &&&Resource| n.attrs.text("connectivity_type") == Some("private");
        let (private, public): (Vec<&&Resource>, Vec<&&Resource>) = nats.partition(is_private);
        may_add.extend(private.iter().map(|n| n.address.clone()));
        hops.extend(public.iter().map(|n| Identity::Resource(n.address.clone())));
    }
    let own = |g: &&&Resource| vpc.is_some() && g.attrs.text("vpc_id") == vpc;
    let known = ids.of_type("aws_internet_gateway").iter().find(own);
    hops.push(match known.filter(|_| named.is_none()) {
        Some(g) => Identity::Resource(g.address.clone()),
        None => outside_gateway(subnet, vpc, named, p),
    });
    p.note(format!(
        "{}: the state does not show where its default route goes: an attacker there uses each `uncertain(...)` of its \
         routes, and no flow does; an override of its routes settles it",
        subnet.address
    ));
    Some(RouteEntry {
        key: RouteKey::Default,
        hops,
        drop: false,
        may_add,
        unread: true,
    })
}

/// The default route of `subnet` through the NAT gateway `id`, which the state does not hold. The route is there for
/// certain. The gateway is in the VPC, and nobody knows whether it gets to the Internet.
fn by_outside_nat(subnet: &Resource, id: &str, p: &mut Pass<'_>) -> RouteEntry {
    let identity = Identity::Gateway(id.to_string());
    if !p.has_identity(&identity) {
        let base = format!("OutsideNat{}", camel(id.strip_prefix("nat-").unwrap_or(id)));
        let internet = Target::Internet(Proof::Assumed);
        declare_outside(
            identity.clone(),
            base,
            id,
            Ty::Preset(Preset::NatGateway),
            vpc_of(subnet, p.ids).into_iter().chain([internet]),
            subnet,
            p,
        );
    }
    p.note(format!(
        "{}: the state does not hold {id}, where its default route goes: an attacker there goes on to the Internet, and \
         no flow does; an override of the attaches of that gateway settles it",
        subnet.address
    ));
    RouteEntry {
        key: RouteKey::Default,
        hops: vec![identity],
        drop: false,
        may_add: Vec::new(),
        unread: false,
    }
}

/// The default route of `subnet` through `id`. The state does not show what that sends on, so the hop has the mark.
fn by_onward(subnet: &Resource, kind: Onward, id: &str, p: &mut Pass<'_>) -> RouteEntry {
    let hop = onward(subnet, kind, id, p);
    p.note(format!(
        "{}: {}, where its default route goes: an attacker there goes on to the Internet and to each VPC that {id} is \
         on, and no flow does; an override of the routes and of the attaches settles it",
        subnet.address,
        not_shown(p.ids, id)
    ));
    may_go_by(RouteKey::Default, hop)
}

/// The routes of `subnet` to other destinations than `0.0.0.0/0` through Transit Gateways and core networks of which the
/// state does not show where they send on: one to each VPC of the state on that gateway, or subnet of it, that the route
/// is the longest prefix for.
fn by_unread_gateways(subnet: &Resource, p: &mut Pass<'_>) -> Vec<RouteEntry> {
    let ids = p.ids;
    let own = subnet.attrs.text("vpc_id");
    let read = |r: &'_ Attrs| {
        let to = Onward::of(r).filter(|(kind, _)| kind.is_hub());
        let net = V4::parse(route_of(r).0.text)?;
        Some((net, to.map(|(kind, id)| (kind, id.to_string()))))
    };
    let mut table: Vec<(V4, Option<(Onward, String)>)> = routes_from(ids, subnet)
        .into_iter()
        .filter_map(read)
        .collect();
    let local = own.and_then(|v| ids.by_id(v)?.attrs.text("cidr_block"));
    table.extend(local.and_then(V4::parse).map(|net| (net, None)));

    let mut out: Vec<RouteEntry> = Vec::new();
    for (i, (net, to)) in table.iter().enumerate() {
        // The state may hold a route twice: in its table and as an `aws_route`.
        if table[..i].iter().any(|(n, _)| n == net) {
            continue;
        }
        let Some((kind, id)) = to else {
            continue;
        };
        let on = on_gateway(*kind, id, p);
        let taken = hybrid::taken_by(p, subnet, id);
        let on: Vec<tgw::OnGateway> = match taken {
            // Its `default` is that of `unread_default`.
            Taken::Unread if !net.is_everything() => on.to_vec(),
            // The tables of the gateway say so themselves.
            Taken::Unread | Taken::Network | Taken::Not => continue,
            Taken::Component => tgw::without_attachment(ids, id, &on).cloned().collect(),
        };
        let routes: Vec<(V4, bool)> = table.iter().map(|(n, t)| (*n, t == to)).collect();
        let (keys, _) = tgw::keys_of(own, *net, &routes, &on, taken == Taken::Unread);
        if keys.is_empty() {
            continue;
        }
        let hop = onward(subnet, *kind, id, p);
        p.note(format!(
            "{}: {}, where a route of it goes: an attacker there goes on to each VPC that the route is for and that {id} \
             is on, and no flow does; an override of its routes settles it",
            subnet.address,
            not_shown(ids, id)
        ));
        out.extend(keys.into_iter().map(|key| may_go_by(key, hop.clone())));
    }
    out
}

fn may_go_by(key: RouteKey, hop: Identity) -> RouteEntry {
    RouteEntry {
        key,
        hops: vec![hop],
        drop: false,
        may_add: Vec::new(),
        unread: true,
    }
}

/// What `from`, a subnet or the gateway `id` itself, sends to by `id`, of which the state does not show where it sends on.
/// Declared once: on each VPC that sends to it or is attached to it, and maybe on the way to the Internet.
pub(super) fn onward(from: &Resource, kind: Onward, id: &str, p: &mut Pass<'_>) -> Identity {
    let identity = Identity::Gateway(id.to_string());
    if !p.has_identity(&identity) {
        let (ty, word, prefix) = kind.declared_as();
        let own = id.rsplit('/').next().unwrap_or(id);
        let base = match held(p.ids, id) {
            Some(r) => format!("Unread{}", base_name(r)),
            None => format!(
                "Outside{word}{}",
                camel(own.strip_prefix(prefix).unwrap_or(own))
            ),
        };
        let mut on: Vec<Target> = vpc_of(from, p.ids).into_iter().collect();
        if kind.is_hub() {
            let there = on_gateway(kind, id, p);
            for vpc in there.iter().map(|v| vpc_by_id(&v.id, p.ids)) {
                if !on.contains(&vpc) {
                    on.push(vpc);
                }
            }
        }
        on.push(Target::Internet(Proof::Assumed));
        declare_outside(identity.clone(), base, id, ty, on, from, p);
    }
    identity
}

/// The VPCs on the Transit Gateway or core network `id`: a route to one is taken only in a VPC that is attached to it.
pub(super) fn on_gateway(kind: Onward, id: &str, p: &mut Pass<'_>) -> Rc<[tgw::OnGateway]> {
    if let Some(known) = p.on_gateways.get(id) {
        return known.clone();
    }
    let ids = p.ids;
    let names_it = |r: &&Attrs| Onward::of(r) == Some((kind, id));
    let separate = ids.of_type("aws_route").iter().map(|r| &r.attrs);
    let by_route: BTreeSet<&str> = separate
        .filter(names_it)
        .filter_map(|r| r.text("route_table_id"))
        .collect();
    let tables = ids.of_type("aws_route_table").iter().filter(|t| {
        t.attrs.blocks("route").iter().any(names_it) || t.id().is_some_and(|t| by_route.contains(t))
    });
    // The table of a subnet may be in another state, and its route in this one.
    let subnets = ids.of_type("aws_subnet").iter();
    let subnets = subnets.filter(|s| table_of(ids, s).is_some_and(|t| by_route.contains(t)));
    let links = ids.of_type("aws_ec2_transit_gateway_vpc_attachment").iter();
    let links = links.filter(|l| l.attrs.text("transit_gateway_id") == Some(id));
    let links = links.filter_map(|l| l.attrs.text("vpc_id"));
    // An attachment to a core network names it by its id and the VPC by its ARN.
    let core = ids.of_type("aws_networkmanager_vpc_attachment").iter();
    let core = core.filter(|l| l.attrs.text("core_network_id") == id.rsplit('/').next());
    let core = core.filter_map(|l| l.attrs.text("vpc_arn")?.rsplit('/').next());
    let by_table = tables.filter_map(|t| t.attrs.text("vpc_id"));
    let by_subnet = subnets.filter_map(|s| s.attrs.text("vpc_id"));
    let vpcs = by_table.chain(links).chain(core).chain(by_subnet);
    let found = tgw::OnGateway::each(ids, vpcs);
    let found: Rc<[tgw::OnGateway]> = found.into();
    p.on_gateways.insert(id.to_string(), found.clone());
    found
}

/// The VPC of `subnet`, which is declared by its id where the state does not hold it.
fn vpc_of(subnet: &Resource, ids: &Ids<'_>) -> Option<Target> {
    Some(vpc_by_id(subnet.attrs.text("vpc_id")?, ids))
}

fn vpc_by_id(id: &str, ids: &Ids<'_>) -> Target {
    match ids.by_id(id) {
        Some(v) if v.tf_type == "aws_vpc" => Target::Resource(v.address.clone()),
        _ => Target::Foreign(id.to_string()),
    }
}

/// Declares what `from` sends to and the state does not show, on the networks `on`.
fn declare_outside(
    identity: Identity,
    base: String,
    label: &str,
    ty: Ty,
    on: impl IntoIterator<Item = Target>,
    from: &Resource,
    p: &mut Pass<'_>,
) {
    let attaches = Field::Attaches(on.into_iter().collect());
    let place = p.region(from).ok().map(|region| Field::In(vec![region]));
    let fields = place.into_iter().chain([attaches]).collect();
    p.use_internet();
    p.declare_identity(identity, base, ty, label.to_string(), fields);
}

/// The internet gateway of `vpc`, the VPC of `subnet`, which the state does not hold, declared once. `id` is its own.
fn outside_gateway(
    subnet: &Resource,
    vpc: Option<&str>,
    id: Option<&str>,
    p: &mut Pass<'_>,
) -> Identity {
    let of = vpc.unwrap_or(subnet.address.as_str());
    let identity = Identity::Gateway(of.to_string());
    if !p.has_identity(&identity) {
        let label = id.map_or_else(|| format!("the internet gateway of {of}"), str::to_string);
        let base = format!(
            "OutsideGateway{}",
            camel(of.strip_prefix("vpc-").unwrap_or(of))
        );
        let internet = Target::Internet(Proof::Proven);
        declare_outside(
            identity.clone(),
            base,
            &label,
            Ty::Preset(Preset::InternetGateway),
            vpc_of(subnet, p.ids).into_iter().chain([internet]),
            subnet,
            p,
        );
    }
    identity
}

/// The id of the route table that the state associates with `subnet`.
pub(super) fn table_of<'a>(ids: &Ids<'a>, subnet: &Resource) -> Option<&'a str> {
    let links = ids.of_type("aws_route_table_association").iter();
    let mut own =
        links.filter(|l| subnet.id().is_some() && l.attrs.text("subnet_id") == subnet.id());
    own.find_map(|l| l.attrs.text("route_table_id"))
}

/// The routes that the state shows in the table of `subnet`, which it may not hold.
pub(super) fn routes_from<'a>(ids: &Ids<'a>, subnet: &Resource) -> Vec<&'a Attrs> {
    let Some(id) = table_of(ids, subnet) else {
        return Vec::new();
    };
    let table = ids.by_id(id).filter(|t| t.tf_type == "aws_route_table");
    let inside = table.map(|t| t.attrs.blocks("route"));
    let separate = ids.of_type("aws_route").iter();
    let separate = separate.filter(|r| r.attrs.text("route_table_id") == Some(id));
    let separate = separate.map(|r| &r.attrs);
    inside.into_iter().flatten().chain(separate).collect()
}

/// A subnet without an association has the main table of its VPC, which is not read.
pub(super) fn default_route<'a>(ids: &Ids<'a>, subnet: &Resource) -> DefaultRoute<'a> {
    let Some(id) = table_of(ids, subnet) else {
        return DefaultRoute::Unread;
    };
    let table = ids.by_id(id).filter(|t| t.tf_type == "aws_route_table");
    let all = routes_from(ids, subnet).into_iter();
    let mut defaults = all.filter(|r| route_of(r).0.text == "0.0.0.0/0").peekable();
    if defaults.peek().is_none() {
        return match table.is_none_or(|t| t.attrs.is_partial("route")) {
            true => DefaultRoute::Unread,
            false => DefaultRoute::Shown,
        };
    }
    let unread = defaults.find_map(|r| {
        let Some(to) = route_of(r).1 else {
            return Some(DefaultRoute::Unread);
        };
        if let Some((kind, id)) = Onward::of(r) {
            return Some(DefaultRoute::Onward(kind, id));
        }
        let by = |attribute| r.text(attribute) == Some(to) && ids.by_id(to).is_none();
        if by("nat_gateway_id") {
            return Some(DefaultRoute::Nat(to));
        }
        (by("gateway_id") && to != "local").then_some(DefaultRoute::Gateway(to))
    });
    unread.unwrap_or(DefaultRoute::Shown)
}

/// Whether `r`, which has an address on the Internet or may have one, may be there for all that the state shows of the
/// routes of the subnets it names by `ids`, which the state may not hold. It is then written `uncertain(Internet)`
/// (docs/terraform.md, Routes that the state does not settle). Says so.
pub(super) fn on_the_internet(r: &Resource, ids: &[&str], p: &mut Pass<'_>) -> bool {
    let open = ids.iter().filter_map(|id| {
        let subnet = p.ids.by_id(id).filter(|s| s.tf_type == "aws_subnet");
        match subnet {
            Some(s) => may_be_public(p.ids, s).then_some(s.address.as_str()),
            None => Some(*id),
        }
    });
    let open: Vec<&str> = open.collect();
    if open.is_empty() {
        return false;
    }
    p.use_internet();
    p.note(format!(
        "{}: the state does not show whether {} has a route to an internet gateway, so it may be on the \
         Internet: an attacker reaches it there, and no flow uses it; an override of its attaches settles it",
        r.address,
        open.join(" or ")
    ));
    true
}

/// The entries of the route table a subnet is associated with that the state proves: the route
/// to `0.0.0.0/0` through an internet gateway or a NAT gateway, and the routes through a VPN
/// gateway, a peering or a Transit Gateway ([`hybrid::route`]). The other routes stay out, with
/// a note each.
fn routes_of(subnet: &Resource, p: &mut Pass<'_>) -> Vec<RouteEntry> {
    let ids = p.ids;
    let table_id = subnet.id().and_then(|id| {
        ids.of_type("aws_route_table_association")
            .iter()
            .find(|a| a.attrs.text("subnet_id") == Some(id))
            .and_then(|a| a.attrs.text("route_table_id"))
    });
    let Some(table_id) = table_id else {
        p.note(format!(
            "{}: no route table association; the VPC main route table is not in the state",
            subnet.address
        ));
        return Vec::new();
    };
    let table_resource = ids
        .by_id(table_id)
        .filter(|t| t.tf_type == "aws_route_table");
    if table_resource.is_none() {
        p.note(format!(
            "{}: route table {table_id} is not in the state",
            subnet.address
        ));
    }
    let by_bgp = hybrid::propagation(p, subnet);
    let propagated = hybrid::propagated(p, subnet);
    let table = table_resource.map(|t| t.attrs.blocks("route"));
    let separate = ids
        .of_type("aws_route")
        .iter()
        .filter(|r| r.attrs.text("route_table_id") == Some(table_id))
        .map(|r| &r.attrs);
    let routes: Vec<&Attrs> = table.into_iter().flatten().chain(separate).collect();
    // The IPv4 routes of the table, which a Transit Gateway in the network form reads by
    // longest prefix.
    let ipv4: Vec<(&str, Option<&str>)> = routes
        .iter()
        .map(|r| route_of(r))
        .filter(|(cidr, _)| cidr.ipv4)
        .map(|(cidr, target)| (cidr.text, target))
        .chain(propagated.iter().map(|(cidr, id)| (*cidr, Some(*id))))
        .collect();

    let mut entries: Vec<RouteEntry> = Vec::new();
    // Of each entry, which of `ipv4` it is from.
    let mut placed: Vec<usize> = Vec::new();
    for route in routes {
        let (cidr, target) = route_of(route);
        let at = ipv4
            .iter()
            .position(|(c, t)| *c == cidr.text && *t == target);
        let at = at.unwrap_or(ipv4.len());
        let Some(raw) = target else {
            p.note(format!(
                "{}: route {cidr}: no target in the state",
                subnet.address
            ));
            continue;
        };
        let Some(target) = ids.by_id(raw) else {
            p.note(format!(
                "{}: route {cidr} -> {raw}: target not in the state",
                subnet.address
            ));
            continue;
        };
        if matches!(
            target.tf_type.as_str(),
            "aws_vpn_gateway" | "aws_vpc_peering_connection" | "aws_ec2_transit_gateway"
        ) {
            if !cidr.ipv4 {
                p.note(format!(
                    "{}: route {} -> {}: only an IPv4 destination maps to a key",
                    subnet.address, cidr.text, target.address
                ));
            } else {
                entries.extend(hybrid::route(p, subnet, cidr.text, target, &ipv4));
                placed.resize(entries.len(), at);
            }
            continue;
        }
        let is_gateway = target.tf_type == "aws_internet_gateway";
        if !is_gateway && target.tf_type != "aws_nat_gateway" {
            p.note(format!(
                "{}: route {} -> {}: {} is not modeled yet",
                subnet.address, cidr.text, target.address, target.tf_type
            ));
            continue;
        }
        if cidr.text != "0.0.0.0/0" {
            if !is_gateway && cidr.ipv4 {
                continue; // By longest prefix over the whole table ([`prefixes`]).
            }
            p.note(format!(
                "{}: route {}: only 0.0.0.0/0 maps to a key",
                subnet.address, cidr.text
            ));
            continue;
        }
        if entries.iter().any(|e| e.key == RouteKey::Default) {
            p.note(format!(
                "{}: route {} -> {}: the subnet already has a default route",
                subnet.address, cidr.text, target.address
            ));
            continue;
        }
        if is_gateway {
            p.public_subnet(&subnet.address, &target.address);
        }
        entries.push(RouteEntry {
            key: RouteKey::Default,
            hops: vec![Identity::Resource(target.address.clone())],
            drop: false,
            may_add: Vec::new(),
            unread: false,
        });
        placed.push(at);
    }
    for (i, (cidr, id)) in propagated.iter().enumerate() {
        if let Some(gateway) = ids.by_id(id) {
            entries.extend(hybrid::route(p, subnet, cidr, gateway, &ipv4));
            placed.resize(entries.len(), ipv4.len() - propagated.len() + i);
        }
    }
    for (net, entry) in prefixes::decided(subnet, &entries, p) {
        let is_it = |(cidr, _): &(&str, _)| V4::parse(cidr) == Some(net);
        let at = ipv4.iter().position(is_it).unwrap_or(ipv4.len());
        // It takes the place of a key that no hop is proven for.
        let same = |e: &RouteEntry| e.key == entry.key && e.hops.is_empty() && !e.drop;
        match entries.iter().position(same) {
            Some(i) => entries[i] = entry,
            None => {
                placed.push(at);
                entries.push(entry);
            }
        }
    }
    // In the order of the table.
    let mut entries: Vec<(usize, RouteEntry)> = placed.into_iter().zip(entries).collect();
    entries.sort_by_key(|(at, _)| *at);
    let entries = entries.into_iter().map(|(_, e)| e).collect();
    // Two routes may name one key (two destinations in a VPC outside the state). The same hops
    // are written once; different hops cannot be told apart, so neither is.
    let (entries, conflicts) = hybrid::merge_keys(entries);
    for key in conflicts {
        p.note(format!(
            "{}: routes to {} go by different hops; neither is written",
            subnet.address,
            match &key {
                RouteKey::Foreign(id) => format!("the VPC {id} outside the state"),
                RouteKey::Network(a) => a.to_string(),
                RouteKey::Cidr { cidr, .. } => cidr.clone(),
                RouteKey::Default => "default".to_string(),
                RouteKey::Internet => "the Internet".to_string(),
                RouteKey::Propagated { far } => format!("everything behind {far}"),
            }
        ));
    }
    entries.into_iter().chain(by_bgp).collect()
}

/// The destination of a route as written in the state, and whether it is an IPv4 CIDR.
pub(super) struct Destination<'r> {
    pub text: &'r str,
    ipv4: bool,
}

impl std::fmt::Display for Destination<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text)
    }
}

/// The destination of a route, and the id it sends to, from a `route` block or an `aws_route`.
pub(super) fn route_of(route: &Attrs) -> (Destination<'_>, Option<&str>) {
    const IPV4: [&str; 2] = ["cidr_block", "destination_cidr_block"];
    const IPV6: [&str; 2] = ["ipv6_cidr_block", "destination_ipv6_cidr_block"];
    const TARGETS: [&str; 10] = [
        "gateway_id",
        "nat_gateway_id",
        "transit_gateway_id",
        "vpc_peering_connection_id",
        "network_interface_id",
        "vpc_endpoint_id",
        "core_network_arn",
        "carrier_gateway_id",
        "local_gateway_id",
        "odb_network_arn",
    ];
    let destination = match IPV4.iter().find_map(|a| route.text(a)) {
        Some(text) => Destination { text, ipv4: true },
        None => Destination {
            text: IPV6
                .iter()
                .find_map(|a| route.text(a))
                .unwrap_or("(no destination)"),
            ipv4: false,
        },
    };
    (destination, TARGETS.iter().find_map(|a| route.text(a)))
}

fn internet_gateway(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let region = p.region(r)?;
    let mut attaches = Vec::new();
    if let Some(vpc) = p.resolve(r, "vpc_id", "aws_vpc") {
        attaches.push(Target::Resource(vpc.address.clone()));
    } else if let Some(id) = r.attrs.text("vpc_id") {
        // The subnets are declared before it, with the VPC that they only name.
        if p.has_identity(&Identity::Foreign(id.to_string())) {
            attaches.push(Target::Foreign(id.to_string()));
        }
    }
    attaches.push(Target::Internet(Proof::Proven));
    p.use_internet();
    p.declare(
        r,
        Ty::Preset(Preset::InternetGateway),
        vec![Field::In(vec![region]), Field::Attaches(attaches)],
    );
    Ok(())
}

fn nat_gateway(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let mut fields = Vec::new();
    if let Some(subnet) = p.resolve(r, "subnet_id", "aws_subnet") {
        let zone = p.zone(subnet, require(subnet, "availability_zone")?)?;
        fields.push(Field::In(vec![zone]));
        fields.push(Field::Attaches(vec![Target::Resource(
            subnet.address.clone(),
        )]));
    } else {
        fields.extend(nat_gateway_outside(r, p));
    }
    p.declare(r, Ty::Preset(Preset::NatGateway), fields);
    Ok(())
}

/// Where a NAT gateway is whose subnet the state does not hold, or that has none because it is one for the whole VPC
/// (`availability_mode = "regional"`): on that subnet, which is declared by its id, or on the VPC. Routes go through
/// it, so it needs a network that it is on for certain (docs/terraform.md, What a state only names).
fn nat_gateway_outside(r: &Resource, p: &mut Pass<'_>) -> Vec<Field> {
    let (id, mut fields, on) = if let Some(id) = r.attrs.text("subnet_id") {
        let why = "the state does not hold its subnet";
        let place = p.zone_unknown(r, "NAT gateway", why, UnreadZone::default());
        (id, place, p.outside_network(id, "OutsideSubnet"))
    } else if let Some(id) = r.attrs.text("vpc_id") {
        let on = match p.resolve(r, "vpc_id", "aws_vpc") {
            Some(vpc) => Target::Resource(vpc.address.clone()),
            None => p.outside_network(id, "OutsideVpc"),
        };
        let place = p.region(r).ok().map(|region| Field::In(vec![region]));
        (id, place.into_iter().collect(), on)
    } else {
        return Vec::new();
    };
    let is_public = r.attrs.text("connectivity_type") != Some("private");
    let internet = is_public && on_the_internet(r, &[id], p);
    let internet = internet.then_some(Target::Internet(Proof::Assumed));
    fields.push(Field::Attaches([on].into_iter().chain(internet).collect()));
    fields
}

/// The target group is the role of the instances the load balancer sends to; an instance
/// fulfils it ([`instance`]). No preset fits: `ElbMultiAz` is a role for the whole balancer.
fn target_group(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    p.declare(r, Ty::Role, vec![Field::Needs(1)]);
    Ok(())
}

/// The `instance_state` values of an instance that does not run (docs/terraform.md, audit C4).
const NOT_RUNNING: [&str; 4] = ["stopping", "stopped", "shutting-down", "terminated"];

fn instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let zone = p.zone(r, require(r, "availability_zone")?)?;
    let mut fields = vec![Field::In(vec![zone])];
    if let Some(id) = r.attrs.text("subnet_id") {
        let subnet = p.resolve_id(r, "subnet_id", id, "aws_subnet");
        let subnet = subnet.map(|s| Target::Resource(s.address.clone()));
        let internet = on_the_internet(r, &[id], p).then_some(Target::Internet(Proof::Assumed));
        let around = match subnet {
            Some(_) => Vec::new(),
            None => may_be_beside(r, r, &[], p),
        };
        let attaches = subnet.into_iter().chain(around).chain(internet);
        fields.push(Field::Attaches(attaches.collect()));
    }
    let roles = target_groups_of(r, p);
    let state = r.attrs.text("instance_state");
    match state.filter(|s| NOT_RUNNING.contains(s)) {
        Some(state) if !roles.is_empty() => p.note(format!(
            "{}: the instance is {state}, and a target group sends nothing to a stopped \
             target; it fulfils none of its target groups",
            r.address
        )),
        Some(_) => {}
        None if !roles.is_empty() => fields.push(Field::Fulfils(roles)),
        None => {}
    }
    p.declare(r, Ty::Preset(Preset::Ec2Instance), fields);
    Ok(())
}

/// The target groups an instance is registered in, in the order of the state.
fn target_groups_of(instance: &Resource, p: &Pass<'_>) -> Vec<Fulfil> {
    let Some(id) = instance.id() else {
        return Vec::new();
    };
    let groups = target_groups_with(p.ids, |target| target == id);
    groups.into_iter().map(Fulfil::of).collect()
}

/// The target groups that call a function, in the order of the state. A target is the ARN of the function,
/// with a version or an alias perhaps.
pub(super) fn target_groups_calling<'a>(function: &str, ids: &Ids<'a>) -> Vec<&'a Address> {
    target_groups_with(ids, |target| {
        let rest = target.strip_prefix(function);
        rest.is_some_and(|r| r.is_empty() || r.starts_with(':'))
    })
}

/// The target groups in which a target that `is_it` accepts is registered.
fn target_groups_with<'a>(ids: &Ids<'a>, is_it: impl Fn(&str) -> bool) -> Vec<&'a Address> {
    let attachments = ids.of_type("aws_lb_target_group_attachment");
    ids.of_type("aws_lb_target_group")
        .iter()
        .filter(|tg| {
            attachments.iter().any(|a| {
                a.attrs.text("target_id").is_some_and(&is_it)
                    && a.attrs.text("target_group_arn").is_some()
                    && a.attrs.text("target_group_arn") == tg.arn()
            })
        })
        .map(|tg| &tg.address)
        .collect()
}

/// A load balancer attaches to every subnet it has a node in. It is in its region, or in its one
/// zone when every subnet is in that zone: a Network Load Balancer may have one, and its node
/// goes down with the zone (audit C5). No preset fits: `ElbSingleAz` is bound to one zone.
/// The networks that `r` may be on beside `subnets`, which it is on, because the state does not hold every subnet of it
/// (docs/terraform.md, Routes that the state does not settle). Says so.
///
/// `by` names the security groups of `r`: itself, or the cluster of an instance of Aurora.
pub(super) fn may_be_beside(
    r: &Resource,
    by: &Resource,
    subnets: &[&Resource],
    p: &mut Pass<'_>,
) -> Vec<Target> {
    let mut around: BTreeSet<Address> = may_hold(p.ids, by).into_iter().cloned().collect();
    for s in subnets {
        around.remove(&s.address);
    }
    if !around.is_empty() {
        p.note(format!(
            "{}: the state does not hold every subnet of it, so it may be on each network of its VPC there: an attacker \
             uses them, and no flow does; an override of its attaches settles it",
            r.address
        ));
        p.may_leave_network(&r.address, around.clone());
    }
    around.into_iter().map(Target::MayBeOn).collect()
}

fn load_balancer(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let ids = r.attrs.texts("subnets");
    let subnets: Vec<&Resource> = ids
        .iter()
        .filter_map(|id| p.resolve_id(r, "subnets", id, "aws_subnet"))
        .collect();
    let zones: BTreeSet<&str> = subnets
        .iter()
        .filter_map(|s| s.attrs.text("availability_zone"))
        .collect();
    let place = match zones.iter().next() {
        Some(zone) if zones.len() == 1 && subnets.len() == ids.len() => {
            let zone = p.zone(r, zone)?;
            p.note(format!(
                "{}: every subnet of the load balancer is in one zone, so it is in that zone",
                r.address
            ));
            zone
        }
        _ => p.region(r)?,
    };
    let listed = Listed::of(&r.attrs, "subnets").required();
    let settled = listed.rest == Rest::Nothing && subnets.len() == ids.len();
    let named: Vec<&str> = match ids.is_empty() {
        true => vec!["its subnets"],
        false => ids,
    };
    // "Internet-facing" is what the provider makes of an absent `internal`.
    let is_public = r.attrs.flag("internal") != Some(true) && on_the_internet(r, &named, p);
    let around = match settled {
        true => Vec::new(),
        false => may_be_beside(r, r, &subnets, p),
    };
    let attaches = subnets
        .iter()
        .map(|s| Target::Resource(s.address.clone()))
        .chain(around)
        .chain(is_public.then_some(Target::Internet(Proof::Assumed)))
        .collect();
    p.declare(
        r,
        Ty::Component,
        vec![
            Field::Type("lb"),
            Field::In(vec![place]),
            Field::Attaches(attaches),
        ],
    );
    Ok(())
}

fn db_instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let primary_zone = require(r, "availability_zone")?;
    let group = datastores::subnet_group(
        p,
        "aws_db_subnet_group",
        r,
        r.attrs.text("db_subnet_group_name"),
    );
    let subnets: Vec<&Resource> = group
        .map(|g| {
            g.attrs
                .texts("subnet_ids")
                .into_iter()
                .filter_map(|id| p.resolve_id(g, "subnet_ids", id, "aws_subnet"))
                .collect()
        })
        .unwrap_or_default();
    let named = datastores::database_subnets(p, r);
    let is_public =
        r.attrs.flag("publicly_accessible") == Some(true) && on_the_internet(r, &named, p);
    // Where the subnet of its zone is not there, it may be on any network of its VPC but the subnets that are there:
    // those are in other zones.
    let shown = |s: &&Resource| s.attrs.text("availability_zone") == Some(primary_zone);
    let around = match is_public && subnets.len() < named.len() && !subnets.iter().any(shown) {
        true => may_be_beside(r, r, &subnets, p),
        false => Vec::new(),
    };
    // The subnets of one zone: a database's interface is in the subnet of its own zone.
    let in_zone = |zone: &str| -> Vec<Target> {
        let there = subnets
            .iter()
            .filter(|s| s.attrs.text("availability_zone") == Some(zone));
        // The standby is in the subnet of its zone, also where that of the primary is not there.
        let around = around.iter().filter(|_| zone == primary_zone);
        there
            .map(|s| Target::Resource(s.address.clone()))
            .chain(around.cloned())
            .chain(is_public.then_some(Target::Internet(Proof::Assumed)))
            .collect()
    };
    let primary = p.zone(r, primary_zone)?;
    if r.attrs.flag("multi_az") != Some(true) {
        let mut fields = vec![Field::In(vec![primary])];
        let own = in_zone(primary_zone);
        if !own.is_empty() {
            fields.push(Field::Attaches(own));
        }
        p.declare(r, Ty::Preset(Preset::RdsSingleAz), fields);
        return Ok(());
    }
    // The zone of the standby is in no attribute. The group shows it where it has one other zone.
    let unread = UnreadZone {
        apart_from: Some(primary_zone.to_string()),
        is_apart: true,
        ..datastores::zone_on(&subnets, named.len())
    };
    let others: Vec<&String> = unread
        .networks
        .keys()
        .filter(|z| *z != primary_zone)
        .collect();
    let standby_zone = match others[..] {
        [one] if unread.is_one_of_them => Some(one.clone()),
        _ => None,
    };
    // RDS takes no group of one zone, so the state does not show all of it.
    let unread = UnreadZone {
        is_one_of_them: unread.is_one_of_them && !others.is_empty(),
        ..unread
    };
    p.note(format!(
        "{}: switchover 120s is AWS's typical failover time, not an upper bound; \
         meetsRto reads it as one, so replace it with a bound you can stand behind",
        r.address
    ));
    let role = r.address.clone();
    // The figures a failover role must state to check. The state holds neither: AWS documents
    // a failover of 60 to 120 seconds and a synchronous copy to the standby.
    let name = p.declare(
        r,
        Ty::Preset(Preset::RdsMultiAz),
        vec![
            Field::Needs(1),
            Field::Switchover("120s"),
            Field::Replication("sync"),
        ]
        .into_iter()
        .chain(standby_zone.is_none().then_some(Field::Apart))
        .collect(),
    );
    for (suffix, zone, primary_member) in [
        ("Primary", Some(primary_zone), true),
        ("Standby", standby_zone.as_deref(), false),
    ] {
        let mut fields = vec![Field::Type("rdbms")];
        match zone {
            Some(zone) => {
                let place: Place = p.zone(r, zone)?;
                fields.push(Field::In(vec![place]));
                let own = in_zone(zone);
                if !own.is_empty() {
                    fields.push(Field::Attaches(own));
                }
            }
            None => {
                let why = "the standby zone is not in the state";
                let mut own = datastores::unplaced(p, r, ("standby", why), unread.clone())?;
                if let Some(Field::Attaches(on)) = own.last_mut().filter(|_| is_public) {
                    on.push(Target::Internet(Proof::Assumed));
                }
                fields.extend(own);
            }
        }
        fields.push(Field::Fulfils(vec![Fulfil {
            role: Identity::Resource(role.clone()),
            wrap: Wrap::primary_if(primary_member),
        }]));
        p.declare_part(&name, suffix, r, Ty::Component, fields);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resource_type_has_one_mapping() {
        let mut seen = BTreeSet::new();
        for m in MAPPINGS {
            assert!(seen.insert(m.tf_type), "{} twice", m.tf_type);
        }
    }
}
