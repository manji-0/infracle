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

# Isolated spokes with centralised egress, on two Transit Gateway route tables.
# The spokes table sends 0.0.0.0/0 to the egress attachment and blackholes 10.0.0.0/8,
# so the spokes reach the internet but not each other. The egress table holds the
# spokes' propagated CIDRs for return traffic. Default association and propagation are off.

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

  egress_cidr = "10.0.0.0/16"
}

# ---------------------------------------------------------------- Transit Gateway

resource "aws_ec2_transit_gateway" "hub" {
  description                     = "hub"
  default_route_table_association = "disable"
  default_route_table_propagation = "disable"
  amazon_side_asn                 = 64512
}

resource "aws_ec2_transit_gateway_route_table" "spokes" {
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  tags               = { Name = "spokes" }
}

resource "aws_ec2_transit_gateway_route_table" "egress" {
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  tags               = { Name = "egress" }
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

  # everything that is not local goes to the hub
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

  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false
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

  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false
}


# ---------------------------------------------------------------- TGW route tables

resource "aws_ec2_transit_gateway_route_table_association" "spoke" {
  for_each                       = local.spokes
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.spoke[each.key].id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.spokes.id
}

resource "aws_ec2_transit_gateway_route_table_association" "egress" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.egress.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.egress.id
}

# return traffic: the egress table learns each spoke's CIDR
resource "aws_ec2_transit_gateway_route_table_propagation" "spoke_to_egress" {
  for_each                       = local.spokes
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.spoke[each.key].id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.egress.id
}

resource "aws_ec2_transit_gateway_route" "spokes_default" {
  destination_cidr_block         = "0.0.0.0/0"
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.egress.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.spokes.id
}

# isolation: nothing private crosses from spoke to spoke, not even by hairpinning at the NAT
resource "aws_ec2_transit_gateway_route" "spokes_isolation" {
  destination_cidr_block         = "10.0.0.0/8"
  blackhole                      = true
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.spokes.id
}
