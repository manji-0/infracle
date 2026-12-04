# Cloudflare in front of the GCP shop (gshop.tf). make_edge_state.py joins the two states.
terraform {
  required_providers { cloudflare = { source = "cloudflare/cloudflare", version = "~> 5.0" } }
}
provider "cloudflare" { api_token = "0123456789abcdef0123456789abcdef01234567" }
variable "account_id" { default = "0123456789abcdef0123456789abcdef" }

resource "cloudflare_zone" "shop" {
  account = { id = var.account_id }
  name    = "shop.example"
}
resource "cloudflare_load_balancer_monitor" "http" {
  account_id = var.account_id
  type       = "http"
  path       = "/healthz"
}
# The GCP global load balancer of gshop.tf, by its address.
resource "cloudflare_load_balancer_pool" "gcp" {
  account_id = var.account_id
  name       = "gcp-tokyo"
  monitor    = cloudflare_load_balancer_monitor.http.id
  origins    = [{ name = "glb", address = "198.51.100.7" }]
}
# An origin outside the state: an AWS load balancer of another team.
resource "cloudflare_load_balancer_pool" "aws" {
  account_id = var.account_id
  name       = "aws-tokyo"
  monitor    = cloudflare_load_balancer_monitor.http.id
  origins = [
    { name = "alb", address = "shop-alb-123.ap-northeast-1.elb.amazonaws.com" },
    { name = "old", address = "203.0.113.99", enabled = false },
  ]
}
resource "cloudflare_load_balancer" "www" {
  zone_id       = cloudflare_zone.shop.id
  name          = "www.shop.example"
  default_pools = [cloudflare_load_balancer_pool.gcp.id, cloudflare_load_balancer_pool.aws.id]
  fallback_pool = cloudflare_load_balancer_pool.aws.id
  proxied       = true
}
resource "cloudflare_dns_record" "api" {
  zone_id = cloudflare_zone.shop.id
  name    = "api.shop.example"
  type    = "A"
  content = "198.51.100.7"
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
