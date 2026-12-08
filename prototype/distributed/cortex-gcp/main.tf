# Cortex 1.x (blocks storage) on a regional GKE cluster in asia-northeast1 (3 zones).
# Terraform holds the platform only: the VPC, the node subnet and the proxy-only subnet, Cloud NAT,
# the cluster and its node pool, the two GCS buckets, and the regional external Application Load
# Balancer in front of the distributors (zonal NEGs). The Cortex pods, memcached and Consul run in
# the cluster (Helm/Jsonnet, not Terraform) and are written by hand in intent.infra.
terraform {
  required_providers {
    google = { source = "hashicorp/google", version = "~> 7.0" }
  }
}

provider "google" {
  project      = "cortex-synthetic"
  region       = "asia-northeast1"
  access_token = "dummy"
}

locals {
  region = "asia-northeast1"
  zones  = ["asia-northeast1-a", "asia-northeast1-b", "asia-northeast1-c"]
}

resource "google_compute_network" "cortex" {
  name                    = "cortex"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "nodes" {
  name                     = "cortex-nodes"
  region                   = local.region
  network                  = google_compute_network.cortex.id
  ip_cidr_range            = "10.40.0.0/20"
  private_ip_google_access = true
  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = "10.48.0.0/14"
  }
  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = "10.52.0.0/20"
  }
}

# The regional external Application Load Balancer runs its Envoy proxies in this subnet.
resource "google_compute_subnetwork" "proxy" {
  name          = "cortex-proxy-only"
  region        = local.region
  network       = google_compute_network.cortex.id
  ip_cidr_range = "10.60.0.0/23"
  purpose       = "REGIONAL_MANAGED_PROXY"
  role          = "ACTIVE"
}

resource "google_compute_router" "nat" {
  name    = "cortex-nat"
  region  = local.region
  network = google_compute_network.cortex.id
}

# Nodes have no external IP. Alertmanager reaches PagerDuty, and every pod reaches GCS through
# Private Google Access, through this NAT.
resource "google_compute_router_nat" "nat" {
  name                               = "cortex-nat"
  router                             = google_compute_router.nat.name
  region                             = local.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

resource "google_container_cluster" "cortex" {
  name                     = "cortex"
  location                 = local.region # regional cluster: control plane replicated over the zones
  node_locations           = local.zones
  network                  = google_compute_network.cortex.id
  subnetwork               = google_compute_subnetwork.nodes.id
  remove_default_node_pool = true
  initial_node_count       = 1
  deletion_protection      = false
  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }
}

resource "google_container_node_pool" "cortex" {
  name       = "cortex"
  cluster    = google_container_cluster.cortex.id
  location   = local.region
  node_count = 4 # per zone: 12 nodes
  node_config {
    machine_type = "n2-highmem-8"
    tags         = ["cortex-node"]
  }
}

# Blocks storage. Regional Standard class, same region as the cluster.
resource "google_storage_bucket" "blocks" {
  name                        = "cortex-synthetic-blocks"
  location                    = "ASIA-NORTHEAST1"
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  force_destroy               = false
}

# Ruler rules and alertmanager configs. The Cortex docs ask for a bucket separate from blocks.
resource "google_storage_bucket" "rules" {
  name                        = "cortex-synthetic-rules"
  location                    = "ASIA-NORTHEAST1"
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
}

# The load balancer's proxies and Google's health checkers reach the distributor pods.
resource "google_compute_firewall" "allow_lb" {
  name          = "cortex-allow-lb"
  network       = google_compute_network.cortex.id
  source_ranges = ["10.60.0.0/23", "130.211.0.0/22", "35.191.0.0/16"]
  target_tags   = ["cortex-node"]
  allow {
    protocol = "tcp"
    ports    = ["8080"]
  }
}

# Standalone zonal NEGs that the GKE NEG controller fills with the distributor pods
# (Service annotation cloud.google.com/neg with exposed_ports and names matching these).
resource "google_compute_network_endpoint_group" "distributor" {
  for_each              = toset(local.zones)
  name                  = "cortex-distributor"
  zone                  = each.value
  network               = google_compute_network.cortex.id
  subnetwork            = google_compute_subnetwork.nodes.id
  network_endpoint_type = "GCE_VM_IP_PORT"
  default_port          = 8080
}

resource "google_compute_region_health_check" "distributor" {
  name   = "cortex-distributor"
  region = local.region
  http_health_check {
    port         = 8080
    request_path = "/ready"
  }
}

resource "google_compute_region_backend_service" "distributor" {
  name                  = "cortex-distributor"
  region                = local.region
  load_balancing_scheme = "EXTERNAL_MANAGED"
  protocol              = "HTTP"
  health_checks         = [google_compute_region_health_check.distributor.id]
  dynamic "backend" {
    for_each = google_compute_network_endpoint_group.distributor
    content {
      group                 = backend.value.id
      balancing_mode        = "RATE"
      max_rate_per_endpoint = 1000
      capacity_scaler       = 1.0
    }
  }
}

resource "google_compute_region_url_map" "distributor" {
  name            = "cortex-distributor"
  region          = local.region
  default_service = google_compute_region_backend_service.distributor.id
}

resource "google_compute_region_target_http_proxy" "distributor" {
  name    = "cortex-distributor"
  region  = local.region
  url_map = google_compute_region_url_map.distributor.id
}

resource "google_compute_address" "distributor" {
  name         = "cortex-remote-write"
  region       = local.region
  network_tier = "PREMIUM"
}

resource "google_compute_forwarding_rule" "remote_write" {
  name                  = "cortex-remote-write"
  region                = local.region
  load_balancing_scheme = "EXTERNAL_MANAGED"
  network_tier          = "PREMIUM"
  network               = google_compute_network.cortex.id
  ip_address            = google_compute_address.distributor.id
  ip_protocol           = "TCP"
  port_range            = "80"
  target                = google_compute_region_target_http_proxy.distributor.id
  depends_on            = [google_compute_subnetwork.proxy]
}
