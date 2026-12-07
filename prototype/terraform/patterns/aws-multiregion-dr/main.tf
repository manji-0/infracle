terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  alias  = "primary"
  region = "ap-northeast-1"
}

provider "aws" {
  alias  = "standby"
  region = "ap-northeast-3"
}

module "tokyo" {
  source    = "./modules/site"
  providers = { aws = aws.primary }
  name      = "app-tokyo"
  cidr      = "10.10.0.0/16"
  ami       = "ami-0tokyo000000000"
  azs = {
    a = { az = "ap-northeast-1a", public = "10.10.0.0/24", private = "10.10.10.0/24" }
    c = { az = "ap-northeast-1c", public = "10.10.1.0/24", private = "10.10.11.0/24" }
  }
}

module "osaka" {
  source    = "./modules/site"
  providers = { aws = aws.standby }
  name      = "app-osaka"
  cidr      = "10.20.0.0/16"
  ami       = "ami-0osaka000000000"
  azs = {
    a = { az = "ap-northeast-3a", public = "10.20.0.0/24", private = "10.20.10.0/24" }
    b = { az = "ap-northeast-3b", public = "10.20.1.0/24", private = "10.20.11.0/24" }
  }
}

# ---- database: Multi-AZ primary in Tokyo, cross-region read replica in Osaka -----------------

resource "aws_db_instance" "primary" {
  provider                    = aws.primary
  identifier                  = "app-tokyo"
  engine                      = "postgres"
  engine_version              = "16.4"
  instance_class              = "db.r6g.large"
  allocated_storage           = 100
  storage_encrypted           = true
  multi_az                    = true
  db_subnet_group_name        = module.tokyo.db_subnet_group
  vpc_security_group_ids      = [module.tokyo.db_security_group]
  username                    = "app"
  manage_master_user_password = true
  backup_retention_period     = 7
  skip_final_snapshot         = true
  # Computed by AWS in a real apply (the primary's current zone); the mock leaves it null.
  availability_zone = "ap-northeast-1a"
}

resource "aws_db_instance" "replica" {
  provider               = aws.standby
  identifier             = "app-osaka-replica"
  replicate_source_db    = aws_db_instance.primary.arn
  instance_class         = "db.r6g.large"
  storage_encrypted      = true
  kms_key_id             = "arn:aws:kms:ap-northeast-3:111111111111:key/replica"
  db_subnet_group_name   = module.osaka.db_subnet_group
  vpc_security_group_ids = [module.osaka.db_security_group]
  skip_final_snapshot    = true
  # Computed by AWS in a real apply; the mock leaves it null.
  availability_zone = "ap-northeast-3a"
}

# ---- DNS failover ---------------------------------------------------------------------------

locals {
  sites = {
    PRIMARY   = { dns = module.tokyo.lb_dns_name, zone = module.tokyo.lb_zone_id, region = "ap-northeast-1" }
    SECONDARY = { dns = module.osaka.lb_dns_name, zone = module.osaka.lb_zone_id, region = "ap-northeast-3" }
  }
}

resource "aws_route53_zone" "main" {
  provider = aws.primary
  name     = "example.jp"
}

resource "aws_route53_health_check" "site" {
  provider          = aws.primary
  for_each          = local.sites
  fqdn              = each.value.dns
  type              = "HTTPS"
  port              = 443
  resource_path     = "/healthz"
  failure_threshold = 3
  request_interval  = 30
}

resource "aws_route53_record" "app" {
  provider        = aws.primary
  for_each        = local.sites
  zone_id         = aws_route53_zone.main.zone_id
  name            = "app.example.jp"
  type            = "A"
  set_identifier  = lower(each.key)
  health_check_id = aws_route53_health_check.site[each.key].id

  failover_routing_policy {
    type = each.key
  }

  alias {
    name                   = each.value.dns
    zone_id                = each.value.zone
    evaluate_target_health = true
  }
}
