// Fixture for T2 (docs/terraform.md): VPN, Direct Connect, VPC peering and Transit Gateway.
// Planned with dummy credentials; make_state.py fills in ids and references (hybrid section).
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

// The application VPC, one subnet and one route table per zone.
resource "aws_vpc" "app" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "app" {
  for_each          = local.azs
  vpc_id            = aws_vpc.app.id
  availability_zone = each.value
  cidr_block        = each.key == "a" ? "10.0.0.0/24" : "10.0.1.0/24"
}
resource "aws_route_table" "app" {
  for_each = local.azs
  vpc_id   = aws_vpc.app.id
}
resource "aws_route_table_association" "app" {
  for_each       = local.azs
  subnet_id      = aws_subnet.app[each.key].id
  route_table_id = aws_route_table.app[each.key].id
}
resource "aws_instance" "app" {
  ami           = "ami-00000000000000000"
  instance_type = "t3.micro"
  subnet_id     = aws_subnet.app["a"].id
}

// On-premises: two customer gateways, three VPN connections on one virtual private gateway.
resource "aws_vpn_gateway" "vgw" { vpc_id = aws_vpc.app.id }
resource "aws_customer_gateway" "tokyo" {
  bgp_asn    = 65000
  ip_address = "203.0.113.10"
  type       = "ipsec.1"
}
resource "aws_customer_gateway" "osaka" {
  bgp_asn    = 65001
  ip_address = "198.51.100.20"
  type       = "ipsec.1"
}
resource "aws_vpn_connection" "tokyo" {
  vpn_gateway_id      = aws_vpn_gateway.vgw.id
  customer_gateway_id = aws_customer_gateway.tokyo.id
  type                = "ipsec.1"
  static_routes_only  = true
}
resource "aws_vpn_connection_route" "tokyo" {
  vpn_connection_id      = aws_vpn_connection.tokyo.id
  destination_cidr_block = "192.168.0.0/16"
}
resource "aws_vpn_connection" "osaka" {
  vpn_gateway_id      = aws_vpn_gateway.vgw.id
  customer_gateway_id = aws_customer_gateway.osaka.id
  type                = "ipsec.1"
  static_routes_only  = true
}
resource "aws_vpn_connection_route" "osaka" {
  for_each               = toset(["192.168.0.0/16", "172.16.0.0/12"])
  vpn_connection_id      = aws_vpn_connection.osaka.id
  destination_cidr_block = each.key
}
// BGP: which destinations it carries is not in the state.
resource "aws_vpn_connection" "backup" {
  vpn_gateway_id      = aws_vpn_gateway.vgw.id
  customer_gateway_id = aws_customer_gateway.tokyo.id
  type                = "ipsec.1"
}
resource "aws_dx_connection" "ty2" {
  name      = "dx-ty2"
  bandwidth = "1Gbps"
  location  = "EqTY2"
}
resource "aws_dx_private_virtual_interface" "ty2" {
  connection_id    = aws_dx_connection.ty2.id
  name             = "vif-ty2"
  vlan             = 100
  address_family   = "ipv4"
  bgp_asn          = 65000
  vpn_gateway_id   = aws_vpn_gateway.vgw.id
}
// Ordered but not yet wired to any gateway.
resource "aws_dx_connection" "os1" {
  name      = "dx-os1"
  bandwidth = "1Gbps"
  location  = "EqOS1"
}
resource "aws_vpn_gateway_route_propagation" "app_c" {
  vpn_gateway_id = aws_vpn_gateway.vgw.id
  route_table_id = aws_route_table.app["c"].id
}

// VPC peering: one to a VPC in this state, one to a partner's VPC that is not.
resource "aws_vpc" "data" { cidr_block = "10.1.0.0/16" }
resource "aws_subnet" "data" {
  vpc_id            = aws_vpc.data.id
  availability_zone = "ap-northeast-1a"
  cidr_block        = "10.1.0.0/24"
}
resource "aws_route_table" "data" {
  vpc_id = aws_vpc.data.id
  route {
    cidr_block                = "10.0.0.0/16"
    vpc_peering_connection_id = aws_vpc_peering_connection.data.id
  }
}
resource "aws_route_table_association" "data" {
  subnet_id      = aws_subnet.data.id
  route_table_id = aws_route_table.data.id
}
resource "aws_vpc_peering_connection" "data" {
  vpc_id      = aws_vpc.app.id
  peer_vpc_id = aws_vpc.data.id
  auto_accept = true
}
resource "aws_vpc_peering_connection" "partner" {
  vpc_id        = aws_vpc.app.id
  peer_vpc_id   = "vpc-0partner"
  peer_owner_id = "111122223333"
}

// Transit Gateway with its default route table; the shared VPC attaches in one zone only.
resource "aws_ec2_transit_gateway" "hub" {}
resource "aws_ec2_transit_gateway_vpc_attachment" "app" {
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  vpc_id             = aws_vpc.app.id
  subnet_ids         = [for s in aws_subnet.app : s.id]
}
resource "aws_vpc" "shared" { cidr_block = "10.2.0.0/16" }
resource "aws_subnet" "shared" {
  vpc_id            = aws_vpc.shared.id
  availability_zone = "ap-northeast-1a"
  cidr_block        = "10.2.0.0/24"
}
resource "aws_route_table" "shared" {
  vpc_id = aws_vpc.shared.id
  route {
    cidr_block         = "10.0.0.0/16"
    transit_gateway_id = aws_ec2_transit_gateway.hub.id
  }
}
resource "aws_route_table_association" "shared" {
  subnet_id      = aws_subnet.shared.id
  route_table_id = aws_route_table.shared.id
}
resource "aws_ec2_transit_gateway_vpc_attachment" "shared" {
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  vpc_id             = aws_vpc.shared.id
  subnet_ids         = [aws_subnet.shared.id]
}
// A VPN that ends on the Transit Gateway, not on a VPC.
resource "aws_vpn_connection" "tgw" {
  transit_gateway_id  = aws_ec2_transit_gateway.hub.id
  customer_gateway_id = aws_customer_gateway.osaka.id
  type                = "ipsec.1"
}

// The application subnets' routes, one set per zone.
resource "aws_route" "app_onprem" {
  for_each               = local.azs
  route_table_id         = aws_route_table.app[each.key].id
  destination_cidr_block = "192.168.0.0/16"
  gateway_id             = aws_vpn_gateway.vgw.id
}
resource "aws_route" "app_branch" {
  for_each               = local.azs
  route_table_id         = aws_route_table.app[each.key].id
  destination_cidr_block = "172.16.0.0/12"
  gateway_id             = aws_vpn_gateway.vgw.id
}
resource "aws_route" "app_data" {
  for_each                  = local.azs
  route_table_id            = aws_route_table.app[each.key].id
  destination_cidr_block    = "10.1.0.0/16"
  vpc_peering_connection_id = aws_vpc_peering_connection.data.id
}
resource "aws_route" "app_partner" {
  for_each                  = local.azs
  route_table_id            = aws_route_table.app[each.key].id
  destination_cidr_block    = "10.9.0.0/16"
  vpc_peering_connection_id = aws_vpc_peering_connection.partner.id
}
resource "aws_route" "app_shared" {
  for_each               = local.azs
  route_table_id         = aws_route_table.app[each.key].id
  destination_cidr_block = "10.2.0.0/16"
  transit_gateway_id     = aws_ec2_transit_gateway.hub.id
}

// A second VPC with its own virtual private gateway, to the same customer gateway in Tokyo.
resource "aws_vpc" "app2" { cidr_block = "10.3.0.0/16" }
resource "aws_subnet" "app2" {
  vpc_id            = aws_vpc.app2.id
  availability_zone = "ap-northeast-1a"
  cidr_block        = "10.3.0.0/24"
}
resource "aws_route_table" "app2" {
  vpc_id = aws_vpc.app2.id
  route {
    cidr_block = "192.168.0.0/16"
    gateway_id = aws_vpn_gateway.vgw2.id
  }
}
resource "aws_route_table_association" "app2" {
  subnet_id      = aws_subnet.app2.id
  route_table_id = aws_route_table.app2.id
}
resource "aws_vpn_gateway" "vgw2" { vpc_id = aws_vpc.app2.id }
resource "aws_vpn_connection" "app2" {
  vpn_gateway_id      = aws_vpn_gateway.vgw2.id
  customer_gateway_id = aws_customer_gateway.tokyo.id
  type                = "ipsec.1"
  static_routes_only  = true
}
resource "aws_vpn_connection_route" "app2" {
  vpn_connection_id      = aws_vpn_connection.app2.id
  destination_cidr_block = "192.168.0.0/16"
}

// A second destination behind the partner's peering, and a route to part of the data VPC only.
resource "aws_route" "app_partner2" {
  for_each                  = local.azs
  route_table_id            = aws_route_table.app[each.key].id
  destination_cidr_block    = "10.10.0.0/16"
  vpc_peering_connection_id = aws_vpc_peering_connection.partner.id
}
resource "aws_route" "app_data_part" {
  for_each                  = local.azs
  route_table_id            = aws_route_table.app[each.key].id
  destination_cidr_block    = "10.1.5.0/24"
  vpc_peering_connection_id = aws_vpc_peering_connection.data.id
}
