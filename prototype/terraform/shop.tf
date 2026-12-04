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
resource "aws_dx_connection" "ty2" {
  name      = "dx-ty2"
  bandwidth = "1Gbps"
  location  = "EqTY2"
}
resource "aws_instance" "app" {
  for_each      = local.azs
  ami           = "ami-12345678"
  instance_type = "t3.small"
  subnet_id     = aws_subnet.private[each.key].id
}
resource "aws_lb" "alb" {
  name               = "shop"
  load_balancer_type = "application"
  subnets            = [for s in aws_subnet.public : s.id]
}
resource "aws_db_subnet_group" "db" {
  name       = "shop"
  subnet_ids = [for s in aws_subnet.private : s.id]
}
resource "aws_db_instance" "orders" {
  identifier           = "orders"
  engine               = "postgres"
  instance_class       = "db.t3.small"
  allocated_storage    = 20
  multi_az             = true
  db_subnet_group_name = aws_db_subnet_group.db.name
  username             = "x"
  password             = "x"
  skip_final_snapshot  = true
}
resource "aws_lb_target_group" "app" {
  name     = "app"
  port     = 80
  protocol = "HTTP"
  vpc_id   = aws_vpc.shop.id
}
resource "aws_lb_target_group_attachment" "app" {
  for_each         = local.azs
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = aws_instance.app[each.key].id
}
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.alb.arn
  port              = 80
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
