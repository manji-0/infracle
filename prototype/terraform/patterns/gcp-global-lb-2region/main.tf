# Web tier on two regional managed instance groups (Tokyo, Osaka) behind one global external
# HTTPS load balancer. Each region has its own subnet and Cloud NAT. PostgreSQL is a regional (HA)
# Cloud SQL instance in Tokyo, reached over private services access.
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
  regions = {
    tokyo = { region = "asia-northeast1", cidr = "10.10.0.0/20", zones = ["asia-northeast1-a", "asia-northeast1-b"] }
    osaka = { region = "asia-northeast2", cidr = "10.20.0.0/20", zones = ["asia-northeast2-a", "asia-northeast2-b"] }
  }
}

resource "google_compute_network" "shop" {
  name                    = "shop"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "web" {
  for_each                 = local.regions
  name                     = "web-${each.key}"
  region                   = each.value.region
  network                  = google_compute_network.shop.id
  ip_cidr_range            = each.value.cidr
  private_ip_google_access = true
}

resource "google_compute_router" "nat" {
  for_each = local.regions
  name     = "nat-${each.key}"
  region   = each.value.region
  network  = google_compute_network.shop.id
}

resource "google_compute_router_nat" "nat" {
  for_each                           = local.regions
  name                               = "nat-${each.key}"
  router                             = google_compute_router.nat[each.key].name
  region                             = each.value.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

# Health checks and the load balancer's proxies reach the instances from Google's ranges.
resource "google_compute_firewall" "allow_lb" {
  name          = "allow-lb-and-health-checks"
  network       = google_compute_network.shop.id
  source_ranges = ["130.211.0.0/22", "35.191.0.0/16"]
  target_tags   = ["web"]
  allow {
    protocol = "tcp"
    ports    = ["8080"]
  }
}

resource "google_compute_region_instance_template" "web" {
  for_each     = local.regions
  name_prefix  = "web-${each.key}-"
  region       = each.value.region
  machine_type = "e2-standard-2"
  tags         = ["web"]
  disk {
    source_image = "debian-cloud/debian-12"
  }
  network_interface {
    network    = google_compute_network.shop.id # computed from the subnetwork; written for the mock
    subnetwork = google_compute_subnetwork.web[each.key].id
  }
  lifecycle { create_before_destroy = true }
}

resource "google_compute_health_check" "web" {
  name = "web"
  http_health_check {
    port         = 8080
    request_path = "/healthz"
  }
}

resource "google_compute_region_instance_group_manager" "web" {
  for_each                  = local.regions
  name                      = "web-${each.key}"
  region                    = each.value.region
  base_instance_name        = "web-${each.key}"
  target_size               = 2
  distribution_policy_zones = each.value.zones
  version { instance_template = google_compute_region_instance_template.web[each.key].id }
  named_port {
    name = "http"
    port = 8080
  }
  auto_healing_policies {
    health_check      = google_compute_health_check.web.id
    initial_delay_sec = 120
  }
}

resource "google_compute_backend_service" "web" {
  name                  = "web"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  protocol              = "HTTP"
  port_name             = "http"
  health_checks         = [google_compute_health_check.web.id]
  dynamic "backend" {
    for_each = local.regions
    content {
      group           = google_compute_region_instance_group_manager.web[backend.key].instance_group
      balancing_mode  = "UTILIZATION"
      capacity_scaler = 1.0
    }
  }
}

resource "google_compute_url_map" "web" {
  name            = "web"
  default_service = google_compute_backend_service.web.id
}

resource "google_compute_managed_ssl_certificate" "web" {
  name = "web"
  managed { domains = ["shop.example.com"] }
}

resource "google_compute_target_https_proxy" "web" {
  name             = "web"
  url_map          = google_compute_url_map.web.id
  ssl_certificates = [google_compute_managed_ssl_certificate.web.id]
}

resource "google_compute_global_address" "web" {
  name = "web"
}

resource "google_compute_global_forwarding_rule" "web" {
  name                  = "web-https"
  target                = google_compute_target_https_proxy.web.id
  ip_address            = google_compute_global_address.web.id
  port_range            = "443"
  load_balancing_scheme = "EXTERNAL_MANAGED"
}

# Cloud SQL over private services access.
resource "google_compute_global_address" "sql" {
  name          = "sql-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.shop.id
}

resource "google_service_networking_connection" "sql" {
  network                 = google_compute_network.shop.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.sql.name]
}

resource "google_sql_database_instance" "orders" {
  name             = "orders"
  region           = "asia-northeast1"
  database_version = "POSTGRES_16"
  depends_on       = [google_service_networking_connection.sql]
  settings {
    tier              = "db-custom-2-7680"
    edition           = "ENTERPRISE"
    availability_type = "REGIONAL"
    location_preference {
      zone           = "asia-northeast1-a"
      secondary_zone = "asia-northeast1-b"
    }
    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.shop.id
    }
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }
  }
}
