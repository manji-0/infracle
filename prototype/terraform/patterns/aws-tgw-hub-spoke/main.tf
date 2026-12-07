terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "ap-northeast-1"
}

# Hub-and-spoke with centralised egress: two app spokes reach the internet and
# on-premises only through the Transit Gateway. The egress VPC owns the NAT
# gateways and the internet gateway. The VPN to on-premises terminates on the TGW.

locals {
  azs = {
    a = "ap-northeast-1a"
    c = "ap-northeast-1c"
  }
  az_index = { a = 0, c = 1 }

  spokes = {
    app1 = "10.1.0.0/16"
    app2 = "10.2.0.0/16"
  }

  # one private subnet per spoke per AZ
  spoke_subnets = merge([
    for spoke, cidr in local.spokes : {
      for az, zone in local.azs : "${spoke}-${az}" => {
        spoke = spoke
        az    = az
        zone  = zone
        cidr  = cidrsubnet(cidr, 8, local.az_index[az])
      }
    }
  ]...)

  egress_cidr  = "10.0.0.0/16"
  onprem_cidr  = "192.168.0.0/16"
  onprem_cgw_ip = "203.0.113.10"
}

# ---------------------------------------------------------------- Transit Gateway

resource "aws_ec2_transit_gateway" "hub" {
  description                     = "hub"
  default_route_table_association = "enable"
  default_route_table_propagation = "enable"
  amazon_side_asn                 = 64512
}

# ---------------------------------------------------------------- spokes

resource "aws_vpc" "spoke" {
  for_each   = local.spokes
  cidr_block = each.value
  tags       = { Name = each.key }
}

resource "aws_subnet" "spoke" {
  for_each          = local.spoke_subnets
  vpc_id            = aws_vpc.spoke[each.value.spoke].id
  cidr_block        = each.value.cidr
  availability_zone = each.value.zone
  tags              = { Name = each.key }
}

resource "aws_route_table" "spoke" {
  for_each = local.spokes
  vpc_id   = aws_vpc.spoke[each.key].id

  # everything that is not local goes to the hub: internet, the other spoke, on-premises
  route {
    cidr_block         = "0.0.0.0/0"
    transit_gateway_id = aws_ec2_transit_gateway.hub.id
  }
}

resource "aws_route_table_association" "spoke" {
  for_each       = local.spoke_subnets
  subnet_id      = aws_subnet.spoke[each.key].id
  route_table_id = aws_route_table.spoke[each.value.spoke].id
}

resource "aws_ec2_transit_gateway_vpc_attachment" "spoke" {
  for_each           = local.spokes
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  vpc_id             = aws_vpc.spoke[each.key].id
  subnet_ids         = [for k, s in local.spoke_subnets : aws_subnet.spoke[k].id if s.spoke == each.key]

  transit_gateway_default_route_table_association = true
  transit_gateway_default_route_table_propagation = true
}

resource "aws_instance" "app" {
  for_each          = local.spoke_subnets
  ami               = "ami-0123456789abcdef0"
  instance_type     = "t3.small"
  subnet_id         = aws_subnet.spoke[each.key].id
  availability_zone = each.value.zone # computed by AWS from the subnet; written for the mock
  tags              = { Name = "app-${each.key}" }
}

# ---------------------------------------------------------------- egress VPC

resource "aws_vpc" "egress" {
  cidr_block = local.egress_cidr
  tags       = { Name = "egress" }
}

resource "aws_subnet" "egress_public" {
  for_each          = local.azs
  vpc_id            = aws_vpc.egress.id
  cidr_block        = cidrsubnet(local.egress_cidr, 8, local.az_index[each.key])
  availability_zone = each.value
  tags              = { Name = "egress-public-${each.key}" }
}

resource "aws_subnet" "egress_tgw" {
  for_each          = local.azs
  vpc_id            = aws_vpc.egress.id
  cidr_block        = cidrsubnet(local.egress_cidr, 8, 10 + local.az_index[each.key])
  availability_zone = each.value
  tags              = { Name = "egress-tgw-${each.key}" }
}

resource "aws_internet_gateway" "egress" {
  vpc_id = aws_vpc.egress.id
}

resource "aws_eip" "nat" {
  for_each = local.azs
  domain   = "vpc"
}

resource "aws_nat_gateway" "egress" {
  for_each      = local.azs
  allocation_id = aws_eip.nat[each.key].id
  subnet_id     = aws_subnet.egress_public[each.key].id
}

# public subnets: internet via the IGW, return traffic to the spokes via the TGW
resource "aws_route_table" "egress_public" {
  vpc_id = aws_vpc.egress.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.egress.id
  }

  dynamic "route" {
    for_each = local.spokes
    content {
      cidr_block         = route.value
      transit_gateway_id = aws_ec2_transit_gateway.hub.id
    }
  }
}

resource "aws_route_table_association" "egress_public" {
  for_each       = local.azs
  subnet_id      = aws_subnet.egress_public[each.key].id
  route_table_id = aws_route_table.egress_public.id
}

# attachment subnets: internet via the NAT gateway of the same AZ
resource "aws_route_table" "egress_tgw" {
  for_each = local.azs
  vpc_id   = aws_vpc.egress.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.egress[each.key].id
  }
}

resource "aws_route_table_association" "egress_tgw" {
  for_each       = local.azs
  subnet_id      = aws_subnet.egress_tgw[each.key].id
  route_table_id = aws_route_table.egress_tgw[each.key].id
}

resource "aws_ec2_transit_gateway_vpc_attachment" "egress" {
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  vpc_id             = aws_vpc.egress.id
  subnet_ids         = [for s in aws_subnet.egress_tgw : s.id]

  transit_gateway_default_route_table_association = true
  transit_gateway_default_route_table_propagation = true
}

# the hub's default route table sends everything unknown to the egress VPC
resource "aws_ec2_transit_gateway_route" "default_to_egress" {
  destination_cidr_block         = "0.0.0.0/0"
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.egress.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway.hub.association_default_route_table_id
}

# ---------------------------------------------------------------- on-premises VPN on the TGW

resource "aws_customer_gateway" "onprem" {
  bgp_asn    = 65000
  ip_address = local.onprem_cgw_ip
  type       = "ipsec.1"
  tags       = { Name = "onprem" }
}

resource "aws_vpn_connection" "onprem" {
  customer_gateway_id = aws_customer_gateway.onprem.id
  transit_gateway_id  = aws_ec2_transit_gateway.hub.id
  type                = "ipsec.1"
  static_routes_only  = true
}

resource "aws_ec2_transit_gateway_route" "onprem" {
  destination_cidr_block         = local.onprem_cidr
  transit_gateway_attachment_id  = aws_vpn_connection.onprem.transit_gateway_attachment_id
  transit_gateway_route_table_id = aws_ec2_transit_gateway.hub.association_default_route_table_id
}
