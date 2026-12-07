# Cloudflare in front of the same web stack in two AWS regions (Tokyo, Osaka). A Cloudflare load
# balancer fails over from the Tokyo pool to the Osaka pool; the hostnames are proxied.
terraform {
  required_providers {
    aws        = { source = "hashicorp/aws", version = "~> 6.0" }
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

provider "cloudflare" { api_token = "0123456789abcdef0123456789abcdef01234567" }

variable "account_id" { default = "0123456789abcdef0123456789abcdef" }

module "tokyo" {
  source = "./modules/web"
  name   = "shop-tokyo"
  region = "ap-northeast-1"
  cidr   = "10.1.0.0/16"
  azs    = { a = "ap-northeast-1a", c = "ap-northeast-1c" }
  ami    = "ami-0123456789abcdef0"
}

module "osaka" {
  source = "./modules/web"
  name   = "shop-osaka"
  region = "ap-northeast-3"
  cidr   = "10.2.0.0/16"
  azs    = { a = "ap-northeast-3a", b = "ap-northeast-3b" }
  ami    = "ami-0fedcba9876543210"
}

resource "cloudflare_zone" "shop" {
  account = { id = var.account_id }
  name    = "shop.example"
}

resource "cloudflare_load_balancer_monitor" "https" {
  account_id     = var.account_id
  type           = "https"
  path           = "/healthz"
  expected_codes = "200"
}

locals {
  origins = {
    tokyo = module.tokyo.alb_dns_name
    osaka = module.osaka.alb_dns_name
  }
}

resource "cloudflare_load_balancer_pool" "web" {
  for_each        = local.origins
  account_id      = var.account_id
  name            = "web-${each.key}"
  monitor         = cloudflare_load_balancer_monitor.https.id
  minimum_origins = 1
  enabled         = true # provider default; written because the mock makes up false
  origins = [{
    name    = "alb-${each.key}"
    address = each.value
    enabled = true # provider default; written for the mock
    weight  = 1    # provider default; written for the mock
    header  = { host = ["www.shop.example"] }
  }]
}

resource "cloudflare_load_balancer" "www" {
  zone_id         = cloudflare_zone.shop.id
  name            = "www.shop.example"
  default_pools   = [cloudflare_load_balancer_pool.web["tokyo"].id, cloudflare_load_balancer_pool.web["osaka"].id]
  fallback_pool   = cloudflare_load_balancer_pool.web["osaka"].id
  steering_policy = "off"
  enabled         = true # provider default; written because the mock makes up false
  proxied         = true
}

# The admin site runs only in Tokyo.
resource "cloudflare_dns_record" "admin" {
  zone_id = cloudflare_zone.shop.id
  name    = "admin.shop.example"
  type    = "CNAME"
  content = module.tokyo.alb_dns_name
  proxied = true
  ttl     = 1
}

resource "cloudflare_dns_record" "apex" {
  zone_id = cloudflare_zone.shop.id
  name    = "shop.example"
  type    = "CNAME"
  content = "www.shop.example"
  proxied = true
  ttl     = 1
}

resource "cloudflare_dns_record" "mx" {
  zone_id  = cloudflare_zone.shop.id
  name     = "shop.example"
  type     = "MX"
  content  = "mail.provider.example"
  priority = 10
  ttl      = 3600
}
