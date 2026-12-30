# Every form in which somebody may call a Cloud Run service or a function of the 2nd generation (docs/callers.md,
# Specification of P54d). One service for each form, so that a check of one says how that form is read. Written for the
# checks: this is no system to copy.
terraform {
  required_providers { google = { source = "hashicorp/google", version = "~> 7.0" } }
}
provider "google" {
  project      = "patterns-synthetic"
  region       = "asia-northeast1"
  access_token = "dummy"
}

locals {
  project = "patterns-synthetic"
  region  = "asia-northeast1"
  sa      = { for n in ["runner", "caller", "deploy", "nightly", "pusher", "minter"] : n => "${n}@patterns-synthetic.iam.gserviceaccount.com" }
  uri     = { for n in keys(local.services) : n => "https://${replace(n, "_", "-")}-7f3kq2-an.a.run.app" }
  all     = "INGRESS_TRAFFIC_ALL"
  lb      = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  # The ingress of each service.
  services = {
    open      = local.all # anyone, by a grant
    unchecked = local.all # anyone, since it asks nobody
    behind    = local.lb  # anyone, and only by a load balancer
    iap       = local.lb  # the same, with Identity-Aware Proxy on the backend service
    networks  = "INGRESS_TRAFFIC_INTERNAL_ONLY"
    private   = local.all # nobody, behind a load balancer
    proxied   = local.all # the same, with Identity-Aware Proxy on the backend service
    pushed    = local.all # by a push subscription, with an account
    evented   = local.all # by an Eventarc trigger for a topic
    stored    = local.all # by an Eventarc trigger for a bucket
    called    = local.all # by another service of the state
    acting    = local.all # by an account as which somebody else may act
    minted    = local.all # by an account of which somebody else makes ID tokens
    unrun     = local.all # by an account that nothing of the state runs as
    partner   = local.all # by an account of another project
    older     = local.all # by the older resource of a grant
    scheduled = local.all # a scheduler job names it
    guarded   = local.all # Identity-Aware Proxy on the service
    caller    = local.all # it calls the others
  }
  invoker = "roles/run.invoker"
  events = {
    fn_logged = "google.cloud.pubsub.topic.v1.messagePublished"
    fn_stored = "google.cloud.storage.object.v1.finalized"
  }
}

resource "google_service_account" "a" {
  for_each   = local.sa
  account_id = each.key
}
resource "google_cloud_run_v2_service" "s" {
  for_each             = local.services
  name                 = replace(each.key, "_", "-")
  location             = local.region
  ingress              = each.value
  invoker_iam_disabled = each.key == "unchecked"
  iap_enabled          = each.key == "guarded"
  template {
    service_account = local.sa[each.key == "caller" ? "caller" : "runner"]
    containers { image = "nginx:1.29" }
  }
}

# ---- by a grant ---------------------------------------------------------------------------------------------------
resource "google_cloud_run_v2_service_iam_member" "s" {
  for_each = {
    open     = "allUsers"
    behind   = "allUsers"
    iap      = "allUsers"
    networks = "allUsers"
    pushed   = "serviceAccount:${local.sa.pusher}"
    called   = "serviceAccount:${local.sa.caller}"
    acting   = "serviceAccount:${local.sa.nightly}"
    minted   = "serviceAccount:${local.sa.minter}"
    unrun    = "serviceAccount:${local.sa.deploy}"
    partner  = "serviceAccount:sync@partner-synthetic.iam.gserviceaccount.com"
  }
  name     = google_cloud_run_v2_service.s[each.key].name
  location = local.region
  role     = local.invoker
  member   = each.value
}
resource "google_cloud_run_service_iam_member" "older" {
  service  = google_cloud_run_v2_service.s["older"].name
  location = local.region
  role     = local.invoker
  member   = "user:ops@example.com"
}
# A job of the state runs as `nightly`, and an engineer may do so too.
resource "google_cloud_run_v2_job" "nightly" {
  name     = "nightly"
  location = local.region
  template {
    template {
      service_account = local.sa.nightly
      containers { image = "nginx:1.29" }
    }
  }
}
resource "google_service_account_iam_member" "acted" {
  service_account_id = "projects/${local.project}/serviceAccounts/${local.sa.nightly}"
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "user:ops@example.com"
}
resource "google_service_account_iam_member" "minted" {
  service_account_id = "projects/${local.project}/serviceAccounts/${local.sa.minter}"
  role               = "roles/iam.serviceAccountOpenIdTokenCreator"
  member             = "user:ops@example.com"
}

# ---- by a message, an event or a name -------------------------------------------------------------------------------
resource "google_pubsub_topic" "t" {
  for_each = toset(["feed", "news", "sink"])
  name     = each.key
}
resource "google_pubsub_subscription" "pushed" {
  name  = "pushed"
  topic = "projects/${local.project}/topics/feed"
  push_config {
    push_endpoint = "${local.uri.pushed}/in"
    oidc_token { service_account_email = local.sa.pusher }
  }
}
resource "google_eventarc_trigger" "evented" {
  name            = "evented"
  location        = local.region
  service_account = local.sa.pusher
  matching_criteria {
    attribute = "type"
    value     = "google.cloud.pubsub.topic.v1.messagePublished"
  }
  transport {
    pubsub { topic = "projects/${local.project}/topics/news" }
  }
  destination {
    cloud_run_service {
      service = google_cloud_run_v2_service.s["evented"].name
      region  = local.region
    }
  }
}
resource "google_eventarc_trigger" "stored" {
  name            = "stored"
  location        = local.region
  service_account = local.sa.pusher
  matching_criteria {
    attribute = "type"
    value     = "google.cloud.storage.object.v1.finalized"
  }
  matching_criteria {
    attribute = "bucket"
    value     = "uploads-synthetic"
  }
  destination {
    cloud_run_service {
      service = google_cloud_run_v2_service.s["stored"].name
      region  = local.region
    }
  }
}
resource "google_cloud_scheduler_job" "nightly" {
  name     = "nightly"
  region   = local.region
  schedule = "0 3 * * *"
  http_target {
    uri         = "${local.uri.scheduled}/run"
    http_method = "POST"
  }
}
# It fills a topic, and through that calls the function below.
resource "google_logging_project_sink" "audit" {
  name        = "audit"
  destination = "pubsub.googleapis.com/projects/${local.project}/topics/sink"
}

# ---- behind a load balancer -----------------------------------------------------------------------------------------
resource "google_compute_region_network_endpoint_group" "lb" {
  for_each              = toset(["behind", "iap", "private", "proxied"])
  name                  = each.key
  region                = local.region
  network_endpoint_type = "SERVERLESS"
  cloud_run { service = google_cloud_run_v2_service.s[each.key].name }
}
resource "google_compute_backend_service" "lb" {
  for_each              = google_compute_region_network_endpoint_group.lb
  name                  = each.key
  load_balancing_scheme = "EXTERNAL_MANAGED"
  protocol              = "HTTPS"
  backend { group = each.value.id }
  dynamic "iap" {
    for_each = contains(["iap", "proxied"], each.key) ? [1] : []
    content { enabled = true }
  }
}
resource "google_compute_url_map" "lb" {
  for_each        = google_compute_backend_service.lb
  name            = each.key
  default_service = each.value.id
}
resource "google_compute_target_http_proxy" "lb" {
  for_each = google_compute_url_map.lb
  name     = each.key
  url_map  = each.value.id
}
resource "google_compute_global_forwarding_rule" "lb" {
  for_each              = google_compute_target_http_proxy.lb
  name                  = each.key
  target                = each.value.id
  port_range            = "80"
  load_balancing_scheme = "EXTERNAL_MANAGED"
}

# ---- functions of the 2nd generation ----------------------------------------------------------------------------------
resource "google_cloudfunctions2_function" "f" {
  for_each = toset(["fn_open", "fn_itself", "fn_idle", "fn_logged", "fn_stored"])
  name     = replace(each.key, "_", "-")
  location = local.region
  build_config {
    runtime     = "nodejs22"
    entry_point = "main"
    source {
      storage_source {
        bucket = "code-synthetic"
        object = "fn.zip"
      }
    }
  }
  service_config {
    service_account_email = local.sa.runner
    ingress_settings      = "ALLOW_ALL"
  }
  dynamic "event_trigger" {
    for_each = { for f, e in local.events : f => e if f == each.key }
    iterator = event
    content {
      event_type   = event.value
      pubsub_topic = event.key == "fn_logged" ? "projects/${local.project}/topics/sink" : null
      dynamic "event_filters" {
        for_each = event.key == "fn_stored" ? [1] : []
        content {
          attribute = "bucket"
          value     = "uploads-synthetic"
        }
      }
    }
  }
}
resource "google_cloud_run_service_iam_member" "fn_open" {
  service  = google_cloudfunctions2_function.f["fn_open"].name
  location = local.region
  role     = local.invoker
  member   = "allUsers"
}
resource "google_cloudfunctions2_function_iam_member" "fn_itself" {
  cloud_function = google_cloudfunctions2_function.f["fn_itself"].name
  location       = local.region
  role           = local.invoker
  member         = "allUsers"
}
