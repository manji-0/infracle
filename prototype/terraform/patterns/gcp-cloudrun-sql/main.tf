# A Cloud Run v2 service behind a global external HTTPS load balancer (serverless NEG). The
# service sends all egress through the VPC (Direct VPC egress); Cloud NAT gives it the Internet.
# It uses Cloud SQL for PostgreSQL (private IP, regional HA) and Memorystore for Redis (Standard HA).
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
  region = "asia-northeast1"
}

resource "google_compute_network" "app" {
  name                    = "app"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "run" {
  name                     = "run-egress"
  region                   = local.region
  network                  = google_compute_network.app.id
  ip_cidr_range            = "10.30.0.0/24"
  private_ip_google_access = true
}

resource "google_compute_router" "nat" {
  name    = "nat"
  region  = local.region
  network = google_compute_network.app.id
}

resource "google_compute_router_nat" "nat" {
  name                               = "nat"
  router                             = google_compute_router.nat.name
  region                             = local.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"
  subnetwork {
    name                    = google_compute_subnetwork.run.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }
}

# Private services access for Cloud SQL and Memorystore.
resource "google_compute_global_address" "psa" {
  name          = "psa-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.app.id
}

resource "google_service_networking_connection" "psa" {
  network                 = google_compute_network.app.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.psa.name]
}

resource "google_sql_database_instance" "main" {
  name             = "main"
  region           = local.region
  database_version = "POSTGRES_16"
  depends_on       = [google_service_networking_connection.psa]
  settings {
    tier              = "db-custom-2-7680"
    edition           = "ENTERPRISE"
    availability_type = "REGIONAL"
    location_preference {
      zone           = "asia-northeast1-a"
      secondary_zone = "asia-northeast1-c"
    }
    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.app.id
    }
  }
}

resource "google_redis_instance" "cache" {
  name                    = "cache"
  region                  = local.region
  tier                    = "STANDARD_HA"
  memory_size_gb          = 5
  redis_version           = "REDIS_7_2"
  location_id             = "asia-northeast1-a"
  alternative_location_id = "asia-northeast1-c"
  authorized_network      = google_compute_network.app.id
  connect_mode            = "PRIVATE_SERVICE_ACCESS"
  depends_on              = [google_service_networking_connection.psa]
}

resource "google_service_account" "api" {
  account_id   = "api-runtime"
  display_name = "api runtime"
}

resource "google_cloud_run_v2_service" "api" {
  name     = "api"
  location = local.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  template {
    service_account = google_service_account.api.email
    scaling {
      min_instance_count = 2
      max_instance_count = 20
    }
    containers {
      image = "asia-northeast1-docker.pkg.dev/shop-synthetic/app/api:1.4.0"
      env {
        name  = "DB_HOST"
        value = google_sql_database_instance.main.private_ip_address
      }
      env {
        name  = "REDIS_HOST"
        value = google_redis_instance.cache.host
      }
    }
    vpc_access {
      egress = "ALL_TRAFFIC"
      network_interfaces {
        network    = google_compute_network.app.id
        subnetwork = google_compute_subnetwork.run.id
      }
    }
  }
}

resource "google_compute_region_network_endpoint_group" "api" {
  name                  = "api-neg"
  region                = local.region
  network_endpoint_type = "SERVERLESS"
  cloud_run {
    service = google_cloud_run_v2_service.api.name
  }
}

resource "google_compute_backend_service" "api" {
  name                  = "api"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  protocol              = "HTTPS"
  backend {
    group = google_compute_region_network_endpoint_group.api.id
  }
}

resource "google_compute_url_map" "api" {
  name            = "api"
  default_service = google_compute_backend_service.api.id
}

resource "google_compute_managed_ssl_certificate" "api" {
  name = "api"
  managed { domains = ["api.shop.example.com"] }
}

resource "google_compute_target_https_proxy" "api" {
  name             = "api"
  url_map          = google_compute_url_map.api.id
  ssl_certificates = [google_compute_managed_ssl_certificate.api.id]
}

resource "google_compute_global_address" "api" {
  name = "api"
}

resource "google_compute_global_forwarding_rule" "api" {
  name                  = "api-https"
  target                = google_compute_target_https_proxy.api.id
  ip_address            = google_compute_global_address.api.id
  port_range            = "443"
  load_balancing_scheme = "EXTERNAL_MANAGED"
}
