# S2c (docs/compromise.md): Cloudflare in front of the GCP shop of gsecure.tf and of a small AWS
# origin, and origin rules that allow Cloudflare's IP ranges. make_cfsecure_state.py joins this
# plan to gsecure.tfstate.json; the Google resources here refer to gsecure's by their self links.
terraform {
  required_providers {
    aws        = { source = "hashicorp/aws", version = "~> 6.0" }
    google     = { source = "hashicorp/google", version = "~> 7.0" }
    cloudflare = { source = "cloudflare/cloudflare", version = "~> 5.0" }
  }
}
provider "aws" {
  region                      = "ap-northeast-1"
  access_key                  = "dummy"
  secret_key                  = "dummy"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
provider "google" {
  project      = "shop-synthetic"
  region       = "asia-northeast1"
  access_token = "dummy"
}
provider "cloudflare" { api_token = "0123456789abcdef0123456789abcdef01234567" }
variable "account_id" { default = "0123456789abcdef0123456789abcdef" }
locals {
  shop_network = "https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/networks/shop"
  web_subnet   = "https://www.googleapis.com/compute/v1/projects/shop-synthetic/regions/asia-northeast1/subnetworks/web"
}

# AWS: a CMS server with a public address, behind Cloudflare, whose group allows only Cloudflare.
resource "aws_vpc" "cms" { cidr_block = "10.20.0.0/16" }
resource "aws_internet_gateway" "cms" { vpc_id = aws_vpc.cms.id }
resource "aws_subnet" "cms" {
  vpc_id            = aws_vpc.cms.id
  cidr_block        = "10.20.0.0/24"
  availability_zone = "ap-northeast-1a"
}
resource "aws_route_table" "cms" {
  vpc_id = aws_vpc.cms.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.cms.id
  }
}
resource "aws_route_table_association" "cms" {
  subnet_id      = aws_subnet.cms.id
  route_table_id = aws_route_table.cms.id
}
# Two of Cloudflare's IPv4 ranges and one IPv6 range, inline.
resource "aws_security_group" "cf_only" {
  name   = "cf-only"
  vpc_id = aws_vpc.cms.id
  ingress {
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["173.245.48.0/20", "103.21.244.0/22"]
    ipv6_cidr_blocks = ["2606:4700::/32"]
  }
}
# Wider than Cloudflare's 104.16.0.0/13 and 104.24.0.0/14: 104.28.0.0/14 is not Cloudflare's.
resource "aws_vpc_security_group_ingress_rule" "cf_wide" {
  security_group_id = aws_security_group.cf_only.id
  cidr_ipv4         = "104.16.0.0/12"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}
resource "aws_instance" "cms" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.cms.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.cf_only.id]
}

# GCP: a portal with an external address that no Cloudflare record names, on the shop network,
# whose rule allows only Cloudflare.
resource "google_compute_firewall" "allow_cloudflare" {
  name          = "allow-cloudflare"
  network       = local.shop_network
  source_ranges = ["162.158.0.0/15", "172.64.0.0/13"]
  target_tags   = ["portal"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
resource "google_compute_instance" "portal" {
  name         = "portal"
  zone         = "asia-northeast1-a"
  machine_type = "e2-small"
  tags         = ["portal"]
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface {
    subnetwork = local.web_subnet
    access_config {}
  }
}

# Cloudflare.
resource "cloudflare_zone" "shop" {
  account = { id = var.account_id }
  name    = "shop.example"
}
resource "cloudflare_load_balancer_monitor" "http" {
  account_id = var.account_id
  type       = "http"
  path       = "/healthz"
}
# The GCP global load balancer of gsecure.tf, by its address.
resource "cloudflare_load_balancer_pool" "gcp" {
  account_id = var.account_id
  name       = "gcp-tokyo"
  monitor    = cloudflare_load_balancer_monitor.http.id
  origins    = [{ name = "glb", address = "198.51.100.7" }]
}
# The CMS server, by the public address make_cfsecure_state.py gives it.
resource "cloudflare_load_balancer_pool" "cms" {
  account_id = var.account_id
  name       = "cms-tokyo"
  monitor    = cloudflare_load_balancer_monitor.http.id
  origins    = [{ name = "cms", address = "203.0.113.30" }]
}
resource "cloudflare_load_balancer" "www" {
  zone_id       = cloudflare_zone.shop.id
  name          = "www.shop.example"
  default_pools = [cloudflare_load_balancer_pool.gcp.id]
  fallback_pool = cloudflare_load_balancer_pool.gcp.id
  proxied       = true
}
# DNS only: clients connect to the CMS server directly.
resource "cloudflare_load_balancer" "status" {
  zone_id       = cloudflare_zone.shop.id
  name          = "status.shop.example"
  default_pools = [cloudflare_load_balancer_pool.cms.id]
  fallback_pool = cloudflare_load_balancer_pool.cms.id
  proxied       = false
}
resource "cloudflare_dns_record" "cms" {
  zone_id = cloudflare_zone.shop.id
  name    = "cms.shop.example"
  type    = "A"
  content = "203.0.113.30"
  proxied = true
  ttl     = 1
}
resource "cloudflare_dns_record" "mail" {
  zone_id  = cloudflare_zone.shop.id
  name     = "shop.example"
  type     = "MX"
  content  = "mx.mail.example"
  priority = 10
  proxied  = false
  ttl      = 3600
}
