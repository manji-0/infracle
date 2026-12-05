terraform {
  required_providers { google = { source = "hashicorp/google", version = "~> 7.0" } }
}
provider "google" {
  project      = "shop-synthetic"
  region       = "asia-northeast1"
  access_token = "dummy"
}
locals { zones = { a = "asia-northeast1-a", b = "asia-northeast1-b" } }

resource "google_compute_network" "shop" {
  name                    = "shop"
  auto_create_subnetworks = false
}
resource "google_compute_subnetwork" "app" {
  name          = "app"
  region        = "asia-northeast1"
  network       = google_compute_network.shop.id
  ip_cidr_range = "10.0.0.0/20"
}
resource "google_compute_subnetwork" "web" {
  name          = "web"
  region        = "asia-northeast1"
  network       = google_compute_network.shop.id
  ip_cidr_range = "10.0.16.0/20"
}
resource "google_compute_router" "nat" {
  name    = "nat-router"
  region  = "asia-northeast1"
  network = google_compute_network.shop.id
}
resource "google_compute_router_nat" "nat" {
  name                               = "nat"
  router                             = google_compute_router.nat.name
  region                             = "asia-northeast1"
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"
  subnetwork {
    name                    = google_compute_subnetwork.app.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }
}
resource "google_compute_instance" "app" {
  for_each     = local.zones
  name         = "app-${each.key}"
  zone         = each.value
  machine_type = "e2-medium"
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface { subnetwork = google_compute_subnetwork.app.id }
  tags = ["app"]
  service_account {
    email  = google_service_account.app.email
    scopes = ["cloud-platform"]
  }
}
resource "google_compute_instance" "bastion" {
  name         = "bastion"
  zone         = "asia-northeast1-a"
  machine_type = "e2-small"
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.web.id
    access_config {}
  }
  tags = ["bastion"]
}
resource "google_compute_instance_group" "app" {
  for_each  = local.zones
  name      = "app-${each.key}"
  zone      = each.value
  instances = [google_compute_instance.app[each.key].self_link]
  named_port {
    name = "http"
    port = 8080
  }
}
resource "google_compute_health_check" "app" {
  name = "app"
  http_health_check { port = 8080 }
}
resource "google_compute_backend_service" "app" {
  name                  = "app"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  health_checks         = [google_compute_health_check.app.id]
  dynamic "backend" {
    for_each = local.zones
    content { group = google_compute_instance_group.app[backend.key].id }
  }
}
resource "google_compute_url_map" "app" {
  name            = "app"
  default_service = google_compute_backend_service.app.id
  host_rule {
    hosts        = ["*"]
    path_matcher = "main"
  }
  path_matcher {
    name            = "main"
    default_service = google_compute_backend_service.app.id
    path_rule {
      paths   = ["/reports/*"]
      service = google_compute_backend_service.reports.id
    }
  }
}
resource "google_compute_target_http_proxy" "app" {
  name    = "app"
  url_map = google_compute_url_map.app.id
}
resource "google_compute_global_forwarding_rule" "app" {
  name                  = "app"
  target                = google_compute_target_http_proxy.app.id
  port_range            = "80"
  load_balancing_scheme = "EXTERNAL_MANAGED"
}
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
  }
}
resource "google_sql_database_instance" "cache" {
  name             = "audit"
  region           = "asia-northeast1"
  database_version = "MYSQL_8_0"
  settings {
    tier              = "db-f1-micro"
    edition           = "ENTERPRISE"
    availability_type = "ZONAL"
    location_preference { zone = "asia-northeast1-b" }
  }
}
resource "google_compute_instance_template" "batch" {
  name_prefix  = "batch-"
  machine_type = "e2-medium"
  disk {
    source_image = "debian-cloud/debian-12"
  }
  network_interface { subnetwork = google_compute_subnetwork.app.id }
  tags = ["batch"]
}
resource "google_compute_region_instance_group_manager" "batch" {
  name               = "batch"
  region             = "asia-northeast1"
  base_instance_name = "batch"
  target_size        = 2
  version { instance_template = google_compute_instance_template.batch.id }
}
resource "google_compute_region_health_check" "batch" {
  name   = "batch"
  region = "asia-northeast1"
  tcp_health_check { port = 9000 }
}
resource "google_compute_region_backend_service" "batch" {
  name                  = "batch"
  region                = "asia-northeast1"
  load_balancing_scheme = "INTERNAL"
  health_checks         = [google_compute_region_health_check.batch.id]
  backend { group = google_compute_region_instance_group_manager.batch.instance_group }
}
resource "google_compute_forwarding_rule" "batch" {
  name                  = "batch"
  region                = "asia-northeast1"
  load_balancing_scheme = "INTERNAL"
  backend_service       = google_compute_region_backend_service.batch.id
  network               = google_compute_network.shop.id
  subnetwork            = google_compute_subnetwork.app.id
  ports                 = ["9000"]
}
resource "google_compute_route" "proxy" {
  name             = "egress-proxy"
  network          = google_compute_network.shop.id
  dest_range       = "0.0.0.0/0"
  next_hop_gateway = "default-internet-gateway"
  priority         = 900
  tags             = ["proxy"]
}

# --- S2b: firewalls, tags, service accounts, a URL map path matcher and a regional internal ALB ---
resource "google_service_account" "app" {
  account_id = "shop-app"
}
resource "google_service_account" "reports" {
  account_id = "shop-reports"
}
resource "google_compute_subnetwork" "proxy" {
  name          = "proxy-only"
  region        = "asia-northeast1"
  network       = google_compute_network.shop.id
  ip_cidr_range = "10.0.32.0/23"
  purpose       = "REGIONAL_MANAGED_PROXY"
  role          = "ACTIVE"
}
resource "google_compute_instance" "reports" {
  name         = "reports"
  zone         = "asia-northeast1-a"
  machine_type = "e2-small"
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface { subnetwork = google_compute_subnetwork.app.id }
  service_account {
    email  = google_service_account.reports.email
    scopes = ["cloud-platform"]
  }
}
resource "google_compute_network" "ops" {
  name                    = "ops"
  auto_create_subnetworks = false
}
resource "google_compute_subnetwork" "ops" {
  name          = "ops"
  region        = "asia-northeast1"
  network       = google_compute_network.ops.id
  ip_cidr_range = "10.1.0.0/24"
}
resource "google_compute_instance" "metrics" {
  name         = "metrics"
  zone         = "asia-northeast1-b"
  machine_type = "e2-small"
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.ops.id
    access_config {}
  }
  tags = ["metrics"]
}
resource "google_compute_instance_group" "reports" {
  name      = "reports"
  zone      = "asia-northeast1-a"
  instances = [google_compute_instance.reports.self_link]
}
resource "google_compute_backend_service" "reports" {
  name                  = "reports"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  health_checks         = [google_compute_health_check.app.id]
  backend { group = google_compute_instance_group.reports.id }
}
resource "google_compute_region_backend_service" "admin" {
  name                  = "admin"
  region                = "asia-northeast1"
  load_balancing_scheme = "INTERNAL_MANAGED"
  protocol              = "HTTP"
  health_checks         = [google_compute_region_health_check.batch.id]
  backend {
    group           = google_compute_instance_group.reports.id
    balancing_mode  = "UTILIZATION"
    capacity_scaler = 1
  }
}
resource "google_compute_region_url_map" "admin" {
  name            = "admin"
  region          = "asia-northeast1"
  default_service = google_compute_region_backend_service.admin.id
}
resource "google_compute_region_target_http_proxy" "admin" {
  name    = "admin"
  region  = "asia-northeast1"
  url_map = google_compute_region_url_map.admin.id
}
resource "google_compute_forwarding_rule" "admin" {
  name                  = "admin"
  region                = "asia-northeast1"
  load_balancing_scheme = "INTERNAL_MANAGED"
  target                = google_compute_region_target_http_proxy.admin.id
  network               = google_compute_network.shop.id
  subnetwork            = google_compute_subnetwork.app.id
  port_range            = "80"
  depends_on            = [google_compute_subnetwork.proxy]
}
resource "google_compute_firewall" "allow_gfe" {
  name          = "allow-gfe"
  network       = google_compute_network.shop.name
  source_ranges = ["130.211.0.0/22", "35.191.0.0/16"]
  target_tags   = ["app"]
  allow {
    protocol = "tcp"
    ports    = ["8080"]
  }
}
resource "google_compute_firewall" "allow_proxy_only" {
  name                    = "allow-proxy-only"
  network                 = google_compute_network.shop.name
  source_ranges           = ["10.0.32.0/23"]
  target_service_accounts = [google_service_account.reports.email]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "allow_ssh" {
  name          = "allow-ssh"
  network       = google_compute_network.shop.name
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["bastion"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
resource "google_compute_firewall" "allow_iap" {
  name          = "allow-iap"
  network       = google_compute_network.shop.name
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["app"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
resource "google_compute_firewall" "allow_from_bastion" {
  name        = "allow-from-bastion"
  network     = google_compute_network.shop.name
  source_tags = ["bastion"]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "allow_reports_from_app" {
  name                    = "allow-reports-from-app"
  network                 = google_compute_network.shop.name
  source_service_accounts = [google_service_account.app.email]
  target_service_accounts = [google_service_account.reports.email]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "allow_batch" {
  name          = "allow-batch"
  network       = google_compute_network.shop.name
  source_ranges = ["10.0.0.0/20"]
  target_tags   = ["batch"]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "allow_partner" {
  name                    = "allow-partner"
  network                 = google_compute_network.shop.name
  source_ranges           = ["198.51.100.0/24"]
  target_service_accounts = [google_service_account.reports.email]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "deny_blocklist" {
  name          = "deny-blocklist"
  network       = google_compute_network.shop.name
  priority      = 100
  source_ranges = ["203.0.113.0/24"]
  target_tags   = ["app"]
  deny { protocol = "tcp" }
}
resource "google_compute_firewall" "allow_metrics" {
  name          = "allow-metrics"
  network       = google_compute_network.ops.name
  disabled      = true
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["metrics"]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "egress_block" {
  name               = "egress-block"
  network            = google_compute_network.shop.name
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
  deny { protocol = "all" }
}
