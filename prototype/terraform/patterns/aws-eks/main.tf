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

# An EKS cluster in private subnets across three AZs, two managed node groups,
# a NAT gateway per AZ, and the internet-facing NLB a Kubernetes Service of
# type LoadBalancer (AWS Load Balancer Controller, IP targets) would create.

locals {
  cluster_name = "shop"
  azs          = ["ap-northeast-1a", "ap-northeast-1c", "ap-northeast-1d"]

  node_groups = {
    system = { instance_types = ["m6i.large"], min = 3, desired = 3, max = 6 }
    app    = { instance_types = ["c6i.xlarge"], min = 3, desired = 6, max = 12 }
  }
}

module "network" {
  source       = "./modules/network"
  name         = "shop"
  cidr         = "10.20.0.0/16"
  azs          = local.azs
  cluster_name = local.cluster_name
}

# ---------------------------------------------------------------- IAM

resource "aws_iam_role" "cluster" {
  name               = "${local.cluster_name}-cluster"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "eks.amazonaws.com" } }] })
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_iam_role" "node" {
  name               = "${local.cluster_name}-node"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })
}

resource "aws_iam_role_policy_attachment" "node" {
  for_each = toset([
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
  ])
  role       = aws_iam_role.node.name
  policy_arn = each.value
}

# ---------------------------------------------------------------- EKS

resource "aws_eks_cluster" "this" {
  name     = local.cluster_name
  role_arn = aws_iam_role.cluster.arn
  version  = "1.33"

  vpc_config {
    subnet_ids              = module.network.private_subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = true
  }

  depends_on = [aws_iam_role_policy_attachment.cluster]
}

resource "aws_eks_node_group" "this" {
  for_each        = local.node_groups
  cluster_name    = aws_eks_cluster.this.name
  node_group_name = each.key
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = module.network.private_subnet_ids
  instance_types  = each.value.instance_types

  scaling_config {
    min_size     = each.value.min
    desired_size = each.value.desired
    max_size     = each.value.max
  }

  depends_on = [aws_iam_role_policy_attachment.node]
}

# ---------------------------------------------------------------- NLB (as the LB controller creates it)

resource "aws_lb" "ingress" {
  name                             = "${local.cluster_name}-ingress"
  load_balancer_type               = "network"
  internal                         = false
  subnets                          = module.network.public_subnet_ids
  enable_cross_zone_load_balancing = true
}

resource "aws_lb_target_group" "ingress" {
  name        = "${local.cluster_name}-ingress"
  port        = 8080
  protocol    = "TCP"
  target_type = "ip"
  vpc_id      = module.network.vpc_id
}

resource "aws_lb_listener" "ingress" {
  load_balancer_arn = aws_lb.ingress.arn
  port              = 443
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.ingress.arn
  }
}
