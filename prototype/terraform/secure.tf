terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "~> 6.0" } }
}
provider "aws" {
  region                      = "ap-northeast-1"
  access_key                  = "dummy"
  secret_key                  = "dummy"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
locals { azs = { a = "ap-northeast-1a", c = "ap-northeast-1c" } }

resource "aws_vpc" "shop" { cidr_block = "10.0.0.0/16" }
resource "aws_internet_gateway" "igw" { vpc_id = aws_vpc.shop.id }
resource "aws_subnet" "public" {
  for_each          = local.azs
  vpc_id            = aws_vpc.shop.id
  availability_zone = each.value
  cidr_block        = each.key == "a" ? "10.0.0.0/24" : "10.0.1.0/24"
  map_public_ip_on_launch = true
}
resource "aws_subnet" "private" {
  for_each          = local.azs
  vpc_id            = aws_vpc.shop.id
  availability_zone = each.value
  cidr_block        = each.key == "a" ? "10.0.10.0/24" : "10.0.11.0/24"
}
resource "aws_eip" "nat" { for_each = local.azs }
resource "aws_nat_gateway" "nat" {
  for_each      = local.azs
  allocation_id = aws_eip.nat[each.key].id
  subnet_id     = aws_subnet.public[each.key].id
}
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.shop.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}
resource "aws_route_table_association" "public" {
  for_each       = local.azs
  subnet_id      = aws_subnet.public[each.key].id
  route_table_id = aws_route_table.public.id
}
resource "aws_route_table" "private" {
  for_each = local.azs
  vpc_id   = aws_vpc.shop.id
}
resource "aws_route" "private_default" {
  for_each               = local.azs
  route_table_id         = aws_route_table.private[each.key].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.nat[each.key].id
}
resource "aws_route" "private_onprem" {
  for_each               = local.azs
  route_table_id         = aws_route_table.private[each.key].id
  destination_cidr_block = "192.168.0.0/16"
  gateway_id             = aws_vpn_gateway.vgw.id
}
resource "aws_route_table_association" "private" {
  for_each       = local.azs
  subnet_id      = aws_subnet.private[each.key].id
  route_table_id = aws_route_table.private[each.key].id
}
resource "aws_vpn_gateway" "vgw" { vpc_id = aws_vpc.shop.id }
resource "aws_customer_gateway" "onprem" {
  bgp_asn    = 65000
  ip_address = "203.0.113.10"
  type       = "ipsec.1"
}
resource "aws_vpn_connection" "onprem" {
  vpn_gateway_id      = aws_vpn_gateway.vgw.id
  customer_gateway_id = aws_customer_gateway.onprem.id
  type                = "ipsec.1"
}
resource "aws_security_group" "alb" {
  name   = "alb"
  vpc_id = aws_vpc.shop.id
  ingress {
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
}
resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.shop.id
  ingress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
    self      = true
  }
}
resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}
resource "aws_security_group" "bastion" {
  name   = "bastion"
  vpc_id = aws_vpc.shop.id
}
resource "aws_security_group_rule" "bastion_ssh" {
  type              = "ingress"
  security_group_id = aws_security_group.bastion.id
  cidr_blocks       = ["192.168.0.0/16"]
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
}
resource "aws_security_group" "reports" {
  name   = "reports"
  vpc_id = aws_vpc.shop.id
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "batch" {
  name   = "batch"
  vpc_id = aws_vpc.shop.id
}
resource "aws_vpc_security_group_ingress_rule" "batch_from_partner" {
  security_group_id = aws_security_group.batch.id
  cidr_ipv4         = "198.51.100.0/24"
  ip_protocol       = "tcp"
  from_port         = 9000
  to_port           = 9000
}
resource "aws_security_group" "db" {
  name   = "db"
  vpc_id = aws_vpc.shop.id
  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.reports.id]
  }
}
resource "aws_security_group_rule" "db_from_app" {
  type                     = "ingress"
  security_group_id        = aws_security_group.db.id
  source_security_group_id = aws_security_group.app.id
  protocol                 = "tcp"
  from_port                = 5432
  to_port                  = 5432
}
resource "aws_vpc_security_group_ingress_rule" "db_from_bastion" {
  security_group_id = aws_security_group.db.id
  cidr_ipv4         = "10.0.0.10/32"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}
resource "aws_instance" "app" {
  for_each               = local.azs
  ami                    = "ami-12345678"
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.private[each.key].id
  vpc_security_group_ids = [aws_security_group.app.id]
}
resource "aws_instance" "bastion" {
  ami                    = "ami-12345678"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public["a"].id
  private_ip             = "10.0.0.10"
  vpc_security_group_ids = [aws_security_group.bastion.id]
}
resource "aws_instance" "reports" {
  ami                    = "ami-12345678"
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.private["c"].id
  vpc_security_group_ids = [aws_security_group.reports.id]
}
resource "aws_instance" "metrics" {
  ami           = "ami-12345678"
  instance_type = "t3.small"
  subnet_id     = aws_subnet.private["a"].id
}
resource "aws_instance" "batch" {
  ami                    = "ami-12345678"
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.private["c"].id
  vpc_security_group_ids = [aws_security_group.batch.id]
}
resource "aws_lb" "alb" {
  name               = "shop"
  load_balancer_type = "application"
  subnets            = [for s in aws_subnet.public : s.id]
  security_groups    = [aws_security_group.alb.id]
}
resource "aws_lb_target_group" "app" {
  name     = "app"
  port     = 8080
  protocol = "HTTP"
  vpc_id   = aws_vpc.shop.id
}
resource "aws_lb_target_group_attachment" "app" {
  for_each         = local.azs
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = aws_instance.app[each.key].id
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.alb.arn
  port              = 443
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
resource "aws_lb" "nlb" {
  name               = "partner"
  load_balancer_type = "network"
  subnets            = [for s in aws_subnet.public : s.id]
}
resource "aws_lb_target_group" "batch" {
  name     = "batch"
  port     = 9000
  protocol = "TCP"
  vpc_id   = aws_vpc.shop.id
}
resource "aws_lb_target_group_attachment" "batch" {
  target_group_arn = aws_lb_target_group.batch.arn
  target_id        = aws_instance.batch.id
}
resource "aws_lb_listener" "partner" {
  load_balancer_arn = aws_lb.nlb.arn
  port              = 9000
  protocol          = "TCP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.batch.arn
  }
}
resource "aws_db_subnet_group" "db" {
  name       = "shop"
  subnet_ids = [for s in aws_subnet.private : s.id]
}
resource "aws_db_instance" "orders" {
  identifier             = "orders"
  engine                 = "postgres"
  instance_class         = "db.t3.small"
  allocated_storage      = 20
  multi_az               = true
  db_subnet_group_name   = aws_db_subnet_group.db.name
  vpc_security_group_ids = [aws_security_group.db.id]
  username               = "x"
  password               = "x"
  skip_final_snapshot    = true
}
