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

# Grafana Loki 3.x in microservices mode on EKS over three zones.
# Terraform owns the network, the cluster, one node group per zone (zone-aware StatefulSets need
# a node in each zone), the bucket for chunks + TSDB index + rule files, and the internet-facing
# ALB that the AWS Load Balancer Controller would create for the nginx gateway (IP targets).
# The Loki pods and the memcached pods are Helm-managed and not in this state.

locals {
  cluster_name = "loki"
  azs          = ["ap-northeast-1a", "ap-northeast-1c", "ap-northeast-1d"]
}

module "network" {
  source       = "./modules/network"
  name         = "loki"
  cidr         = "10.30.0.0/16"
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
    endpoint_public_access  = false
  }

  depends_on = [aws_iam_role_policy_attachment.cluster]
}

# One node group per zone, so each zone's ingester StatefulSet and its EBS volumes have nodes in
# that zone.
resource "aws_eks_node_group" "zone" {
  for_each        = toset(["a", "c", "d"])
  cluster_name    = aws_eks_cluster.this.name
  node_group_name = "loki-${each.key}"
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = [module.network.private_subnet_ids[index(["a", "c", "d"], each.key)]]
  instance_types  = ["r6i.2xlarge"]
  labels          = { "topology.kubernetes.io/zone" = "ap-northeast-1${each.key}" }

  scaling_config {
    min_size     = 2
    desired_size = 3
    max_size     = 6
  }

  depends_on = [aws_iam_role_policy_attachment.node]
}

# ---------------------------------------------------------------- object storage

resource "aws_s3_bucket" "loki" {
  bucket = "loki-chunks-index-apne1"
}

resource "aws_s3_bucket_lifecycle_configuration" "loki" {
  bucket = aws_s3_bucket.loki.id
  rule {
    id     = "abort-mpu"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

# ---------------------------------------------------------------- ingress (ALB -> nginx gateway pods)

resource "aws_security_group" "alb" {
  name   = "loki-alb"
  vpc_id = module.network.vpc_id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_lb" "gateway" {
  name               = "loki-gateway"
  load_balancer_type = "application"
  internal           = false
  subnets            = module.network.public_subnet_ids
  security_groups    = [aws_security_group.alb.id]
}

resource "aws_lb_target_group" "gateway" {
  name        = "loki-gateway"
  port        = 8080
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = module.network.vpc_id
}

resource "aws_lb_listener" "gateway" {
  load_balancer_arn = aws_lb.gateway.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = "arn:aws:acm:ap-northeast-1:111111111111:certificate/00000000-0000-0000-0000-000000000000"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.gateway.arn
  }
}
