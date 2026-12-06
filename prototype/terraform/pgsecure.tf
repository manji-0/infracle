# S3c (docs/compromise.md): Pub/Sub topics and subscriptions, Cloud Run services and Cloud Run
# functions on the GCP shop of gsecure.tf, and the IAM grants that decide who may publish.
# make_pgsecure_state.py joins this plan to gsecure.tfstate.json; the resources here refer to
# gsecure's by their self links and the emails of its service accounts.
terraform {
  required_providers {
    google = { source = "hashicorp/google", version = "~> 7.0" }
  }
}
provider "google" {
  project      = "shop-synthetic"
  region       = "asia-northeast1"
  access_token = "dummy"
}
locals {
  project    = "shop-synthetic"
  app_sa     = "shop-app@shop-synthetic.iam.gserviceaccount.com"
  reports_sa = "shop-reports@shop-synthetic.iam.gserviceaccount.com"
  app_subnet = "https://www.googleapis.com/compute/v1/projects/shop-synthetic/regions/asia-northeast1/subnetworks/app"
  # The Pub/Sub service agent of the project (project number 123456789012).
  pubsub_agent = "service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com"
}

# --- topics ---
resource "google_pubsub_topic" "orders" { name = "orders" }
resource "google_pubsub_topic" "jobs" { name = "jobs" }
resource "google_pubsub_topic" "results" { name = "results" }
resource "google_pubsub_topic" "open" { name = "open" }
resource "google_pubsub_topic" "partner_in" { name = "partner-in" }
resource "google_pubsub_topic" "audit" { name = "audit" }
resource "google_pubsub_topic" "jobs_dead" { name = "jobs-dead" }
resource "google_pubsub_topic" "orphan" { name = "orphan" }

# --- the identities the services run as ---
resource "google_service_account" "worker" { account_id = "shop-worker" }
resource "google_service_account" "notifier" { account_id = "shop-notifier" }
resource "google_service_account" "pusher" { account_id = "shop-pusher" }
# No part of the state runs as ci: someone outside the state does.
resource "google_service_account" "ci" { account_id = "shop-ci" }

# --- readers ---
# A Cloud Run service with a service account of its own, attached to the app subnetwork for its
# egress, that a push subscription of jobs calls.
resource "google_cloud_run_v2_service" "worker" {
  name                = "worker"
  location            = "asia-northeast1"
  ingress             = "INGRESS_TRAFFIC_INTERNAL_ONLY"
  deletion_protection = false
  template {
    service_account = google_service_account.worker.email
    containers { image = "asia-northeast1-docker.pkg.dev/shop-synthetic/app/worker:1" }
    vpc_access {
      network_interfaces { subnetwork = local.app_subnet }
      egress = "PRIVATE_RANGES_ONLY"
    }
  }
}
# A Cloud Run service with no service account: it runs as the default identity.
resource "google_cloud_run_v2_service" "intake" {
  name                = "intake"
  location            = "asia-northeast1"
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false
  template {
    containers { image = "asia-northeast1-docker.pkg.dev/shop-synthetic/app/intake:1" }
  }
}
# A function an event trigger on orders calls; its subscription is not in the state.
resource "google_cloudfunctions2_function" "notifier" {
  name     = "notifier"
  location = "asia-northeast1"
  build_config {
    runtime     = "python312"
    entry_point = "main"
    source {
      storage_source {
        bucket = "shop-synthetic-src"
        object = "notifier.zip"
      }
    }
  }
  service_config { service_account_email = google_service_account.notifier.email }
  event_trigger {
    event_type     = "google.cloud.pubsub.topic.v1.messagePublished"
    pubsub_topic   = google_pubsub_topic.orders.id
    trigger_region = "asia-northeast1"
    retry_policy   = "RETRY_POLICY_RETRY"
  }
}
# A function with no service account, triggered by partner-in.
resource "google_cloudfunctions2_function" "partner_sync" {
  name     = "partner-sync"
  location = "asia-northeast1"
  build_config {
    runtime     = "python312"
    entry_point = "main"
    source {
      storage_source {
        bucket = "shop-synthetic-src"
        object = "partner-sync.zip"
      }
    }
  }
  event_trigger {
    event_type     = "google.cloud.pubsub.topic.v1.messagePublished"
    pubsub_topic   = google_pubsub_topic.partner_in.id
    trigger_region = "asia-northeast1"
  }
}

# --- subscriptions ---
# Push to worker, with a dead-letter topic.
resource "google_pubsub_subscription" "jobs_worker" {
  name  = "jobs-worker"
  topic = google_pubsub_topic.jobs.id
  push_config {
    push_endpoint = "${google_cloud_run_v2_service.worker.uri}/push"
    oidc_token { service_account_email = google_service_account.pusher.email }
  }
  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.jobs_dead.id
    max_delivery_attempts = 5
  }
}
# Push to intake; the topic by its short name.
resource "google_pubsub_subscription" "open_intake" {
  name  = "open-intake"
  topic = google_pubsub_topic.open.name
  push_config { push_endpoint = google_cloud_run_v2_service.intake.uri }
}
# Pull: the reports VM may consume it (a subscriber grant on the subscription).
resource "google_pubsub_subscription" "results_reports" {
  name  = "results-reports"
  topic = google_pubsub_topic.results.id
}
resource "google_pubsub_subscription_iam_member" "results_reports" {
  subscription = google_pubsub_subscription.results_reports.name
  role         = "roles/pubsub.subscriber"
  member       = "serviceAccount:${local.reports_sa}"
}
# Pull on audit, that no grant in the state lets anyone consume.
resource "google_pubsub_subscription" "audit_pull" {
  name  = "audit-pull"
  topic = google_pubsub_topic.audit.id
}
# Pull on the dead-letter topic; worker may consume it through a project grant.
resource "google_pubsub_subscription" "jobs_dead_pull" {
  name  = "jobs-dead-pull"
  topic = google_pubsub_topic.jobs_dead.id
}
# Delivers to BigQuery, outside the model.
resource "google_pubsub_subscription" "orders_bq" {
  name  = "orders-bq"
  topic = google_pubsub_topic.orders.id
  bigquery_config { table = "shop-synthetic.analytics.orders" }
}

# --- who may publish ---
# On a topic, one member.
resource "google_pubsub_topic_iam_member" "orders_app" {
  topic  = google_pubsub_topic.orders.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:${local.app_sa}"
}
# On a topic, a binding of several members: a person among them.
resource "google_pubsub_topic_iam_binding" "jobs_publishers" {
  topic   = google_pubsub_topic.jobs.name
  role    = "roles/pubsub.publisher"
  members = ["serviceAccount:${local.app_sa}", "user:ops@example.com"]
}
# A broader predefined role.
resource "google_pubsub_topic_iam_member" "results_worker" {
  topic  = google_pubsub_topic.results.name
  role   = "roles/pubsub.editor"
  member = "serviceAccount:${google_service_account.worker.email}"
}
# Anyone.
resource "google_pubsub_topic_iam_member" "open_all" {
  topic  = google_pubsub_topic.open.name
  role   = "roles/pubsub.publisher"
  member = "allUsers"
}
# A service account of another project.
resource "google_pubsub_topic_iam_member" "partner_in_partner" {
  topic  = google_pubsub_topic.partner_in.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:sync@partner-project.iam.gserviceaccount.com"
}
# A grant with a condition.
resource "google_pubsub_topic_iam_member" "audit_reports" {
  topic  = google_pubsub_topic.audit.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:${local.reports_sa}"
  condition {
    title      = "until-2027"
    expression = "request.time < timestamp(\"2027-01-01T00:00:00Z\")"
  }
}
# A log sink's writer: an account Google manages, not a service agent of the form service-<n>@.
resource "google_pubsub_topic_iam_member" "audit_sink" {
  topic  = google_pubsub_topic.audit.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com"
}
# A custom role, granted on a topic.
resource "google_project_iam_custom_role" "audit_writer" {
  role_id     = "auditWriter"
  title       = "Audit writer"
  permissions = ["pubsub.topics.publish", "pubsub.topics.get"]
}
resource "google_pubsub_topic_iam_member" "audit_notifier" {
  topic  = google_pubsub_topic.audit.name
  role   = google_project_iam_custom_role.audit_writer.id
  member = "serviceAccount:${google_service_account.notifier.email}"
}
# The whole policy of the dead-letter topic: the Pub/Sub service agent forwards to it.
resource "google_pubsub_topic_iam_policy" "jobs_dead" {
  topic       = google_pubsub_topic.jobs_dead.name
  policy_data = data.google_iam_policy.jobs_dead.policy_data
}
data "google_iam_policy" "jobs_dead" {
  binding {
    role    = "roles/pubsub.publisher"
    members = ["serviceAccount:${local.pubsub_agent}"]
  }
}
# On the project: every topic.
resource "google_project_iam_member" "worker_subscriber" {
  project = local.project
  role    = "roles/pubsub.subscriber"
  member  = "serviceAccount:${google_service_account.worker.email}"
}
resource "google_project_iam_binding" "ci_editor" {
  project = local.project
  role    = "roles/editor"
  members = ["serviceAccount:${google_service_account.ci.email}"]
}
# Roles that do not publish.
resource "google_project_iam_member" "worker_logs" {
  project = local.project
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.worker.email}"
}
resource "google_project_iam_member" "app_metrics" {
  project = local.project
  role    = "roles/monitoring.metricWriter"
  member  = "serviceAccount:${local.app_sa}"
}
