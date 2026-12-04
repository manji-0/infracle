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
