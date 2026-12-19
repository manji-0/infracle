# P45 pattern: service accounts and grants that chain into escalations (docs/iam-import.md).
# Written before the import reads IAM into permission sets.
#
# - app (instance): publishes to jobs; may mint tokens for deployer.
# - deployer: may update and delete Cloud Run services in the project (roles/run.developer, which
#   has no actAs), and may attach admin to a resource (serviceAccountUser on admin).
# - worker (Cloud Run): full control of Compute Engine instances in the project.
# - admin: roles/cloudsql.admin in the project.
# - reports: writes logs only.
# - ops@example.com: may mint tokens for every service account of the project, under a condition.

terraform {
  required_providers {
    google = { source = "hashicorp/google", version = "~> 7.0" }
  }
}

provider "google" {
  project      = "patterns-synthetic" # the project mockstate.py gives every id
  region       = "asia-northeast1"
  access_token = "dummy"
}

locals {
  project = "patterns-synthetic"
  region  = "asia-northeast1"
  # A mock makes up a service account's email and name, and the provider checks their shape where
  # they are used, so the configuration writes them; fixstate.py gives the accounts the same values.
  sa = { for k, id in {
    app = "app-runtime", deployer = "deployer", worker = "worker-runtime", admin = "sql-admin", reports = "reports"
  } : k => "${id}@patterns-synthetic.iam.gserviceaccount.com" }
}

# ---- network, compute, data -----------------------------------------------------------------

resource "google_compute_network" "app" {
  name                    = "app"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "app" {
  name          = "app"
  region        = local.region
  network       = google_compute_network.app.id
  ip_cidr_range = "10.40.0.0/24"
}

resource "google_compute_instance" "app" {
  name         = "app"
  zone         = "asia-northeast1-a"
  machine_type = "e2-medium"
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface { subnetwork = google_compute_subnetwork.app.id }
  service_account {
    email  = local.sa.app
    scopes = ["cloud-platform"]
  }
}

resource "google_sql_database_instance" "orders" {
  name             = "orders"
  region           = local.region
  database_version = "POSTGRES_16"
  settings {
    tier              = "db-custom-2-7680"
    edition           = "ENTERPRISE"
    availability_type = "ZONAL"
    location_preference { zone = "asia-northeast1-a" }
    ip_configuration { ipv4_enabled = true }
  }
  deletion_protection = false
}

resource "google_cloud_run_v2_service" "worker" {
  name     = "worker"
  location = local.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"
  template {
    service_account = local.sa.worker
    containers { image = "asia-northeast1-docker.pkg.dev/patterns-synthetic/app/worker:1.0.0" }
  }
}

resource "google_pubsub_topic" "jobs" {
  name = "jobs"
}

# ---- service accounts -----------------------------------------------------------------------

resource "google_service_account" "app" {
  account_id = "app-runtime"
}

resource "google_service_account" "deployer" {
  account_id = "deployer"
}

resource "google_service_account" "worker" {
  account_id = "worker-runtime"
}

resource "google_service_account" "admin" {
  account_id = "sql-admin"
}

resource "google_service_account" "reports" {
  account_id = "reports"
}

# ---- grants ---------------------------------------------------------------------------------

resource "google_pubsub_topic_iam_member" "jobs_app" {
  topic  = google_pubsub_topic.jobs.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:${local.sa.app}"
}

resource "google_service_account_iam_member" "deployer_app" {
  service_account_id = "projects/${local.project}/serviceAccounts/${local.sa.deployer}"
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${local.sa.app}"
}

resource "google_project_iam_member" "deployer_run" {
  project = local.project
  role    = "roles/run.developer"
  member  = "serviceAccount:${local.sa.deployer}"
}

resource "google_service_account_iam_member" "admin_deployer" {
  service_account_id = "projects/${local.project}/serviceAccounts/${local.sa.admin}"
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${local.sa.deployer}"
}

resource "google_project_iam_member" "worker_compute" {
  project = local.project
  role    = "roles/compute.instanceAdmin"
  member  = "serviceAccount:${local.sa.worker}"
}

resource "google_project_iam_member" "admin_sql" {
  project = local.project
  role    = "roles/cloudsql.admin"
  member  = "serviceAccount:${local.sa.admin}"
}

resource "google_project_iam_member" "reports_logs" {
  project = local.project
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${local.sa.reports}"
}

resource "google_project_iam_member" "ops_tokens" {
  project = local.project
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "user:ops@example.com"
  condition {
    title      = "office hours"
    expression = "request.time.getHours('Asia/Tokyo') >= 9 && request.time.getHours('Asia/Tokyo') < 18"
  }
}
