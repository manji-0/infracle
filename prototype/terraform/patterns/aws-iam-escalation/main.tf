# P45 pattern: IAM roles, a user and a group whose policies chain into escalations
# (docs/iam-import.md). Written before the import reads IAM into permission sets.
#
# - app (instance profile): sends to jobs, assumes deployer, reads an S3 bucket the import does not
#   model; denies deleting the DB, and denies sending to jobs from outside the VPC.
# - deployer: trusted by app, the ci user and worker; rewrites the worker function's code, and may
#   pass admin-* roles from inside the VPC.
# - worker (Lambda): receives and deletes from jobs; a known managed policy (logs only).
# - admin-breakglass: AdministratorAccess, trusted by EC2 only.
# - batch: may put a policy on itself; denies deleting the DB.
# - reports: PowerUserAccess (NotAction iam:*, organizations:*, account:*).
# - insights: a managed policy whose content is not in the state and not in the table.
# - partner: trusted by another account (external id); sends to jobs from one public range.
# - ci user, in group ops: assumes deployer; the group receives from every queue.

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

locals {
  account = "111111111111" # the account mockstate.py gives every ARN
  ec2     = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }] })
  lambda  = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}

# ---- network, compute, data -----------------------------------------------------------------

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "a" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.1.0/24"
  availability_zone = "ap-northeast-1a"
}

resource "aws_subnet" "c" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.2.0/24"
  availability_zone = "ap-northeast-1c"
}

resource "aws_instance" "app" {
  ami                  = "ami-0123456789abcdef0"
  instance_type        = "t3.medium"
  subnet_id            = aws_subnet.a.id
  availability_zone    = "ap-northeast-1a" # computed by AWS from the subnet; written for the mock
  iam_instance_profile = aws_iam_instance_profile.app.name
}

resource "aws_db_subnet_group" "orders" {
  name       = "orders"
  subnet_ids = [aws_subnet.a.id, aws_subnet.c.id]
}

resource "aws_db_instance" "orders" {
  identifier                  = "orders"
  engine                      = "postgres"
  engine_version              = "17"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 50
  username                    = "app"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.orders.name
  availability_zone           = "ap-northeast-1a"
  multi_az                    = false
  skip_final_snapshot         = true
}

resource "aws_sqs_queue" "jobs" {
  name = "jobs"
}

resource "aws_lambda_function" "worker" {
  function_name = "worker"
  role          = aws_iam_role.worker.arn
  runtime       = "python3.13"
  handler       = "worker.handler"
  filename      = "worker.zip"
}

resource "aws_lambda_event_source_mapping" "worker_jobs" {
  event_source_arn = aws_sqs_queue.jobs.arn
  function_name    = aws_lambda_function.worker.arn
}

# ---- roles ----------------------------------------------------------------------------------

resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = local.ec2
}

resource "aws_iam_instance_profile" "app" {
  name = "app"
  role = aws_iam_role.app.name
}

resource "aws_iam_role_policy" "app" {
  name = "app"
  role = aws_iam_role.app.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.jobs.arn },
      { Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.deployer.arn },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::orders-exports/*" },
      { Effect = "Deny", Action = "rds:DeleteDBInstance", Resource = "*" },
      {
        Effect    = "Deny", Action = "sqs:SendMessage", Resource = aws_sqs_queue.jobs.arn
        Condition = { StringNotEquals = { "aws:SourceVpc" = aws_vpc.main.id } }
      },
    ]
  })
}

resource "aws_iam_role" "deployer" {
  name = "deployer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = [aws_iam_role.app.arn, aws_iam_user.ci.arn, aws_iam_role.worker.arn] }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "deployer" {
  name = "deploy"
  role = aws_iam_role.deployer.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["lambda:UpdateFunctionCode", "lambda:GetFunction"], Resource = aws_lambda_function.worker.arn },
      {
        Effect    = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::${local.account}:role/admin-*"
        Condition = { StringEquals = { "aws:SourceVpc" = aws_vpc.main.id } }
      },
    ]
  })
}

resource "aws_iam_role" "worker" {
  name               = "worker"
  assume_role_policy = local.lambda
}

resource "aws_iam_role_policy_attachment" "worker_logs" {
  role       = aws_iam_role.worker.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_policy" "worker_jobs" {
  name = "worker-jobs"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"], Resource = aws_sqs_queue.jobs.arn }]
  })
}

resource "aws_iam_role_policy_attachment" "worker_jobs" {
  role       = aws_iam_role.worker.name
  policy_arn = aws_iam_policy.worker_jobs.arn
}

resource "aws_iam_role" "admin" {
  name               = "admin-breakglass"
  assume_role_policy = local.ec2
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role" "batch" {
  name               = "batch"
  assume_role_policy = local.ec2
}

resource "aws_iam_role_policy" "batch" {
  name = "batch"
  role = aws_iam_role.batch.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:PutRolePolicy", Resource = aws_iam_role.batch.arn },
      { Effect = "Deny", Action = "rds:DeleteDBInstance", Resource = "*" },
    ]
  })
}

resource "aws_iam_role" "reports" {
  name               = "reports"
  assume_role_policy = local.ec2
}

resource "aws_iam_role_policy_attachment" "reports" {
  role       = aws_iam_role.reports.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
}

resource "aws_iam_role" "insights" {
  name               = "insights"
  assume_role_policy = local.ec2
}

resource "aws_iam_role_policy_attachment" "insights" {
  role       = aws_iam_role.insights.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLambdaInsightsExecutionRolePolicy"
}

resource "aws_iam_role" "partner" {
  name = "partner"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::444455556666:root" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "sts:ExternalId" = "partner-7f3a" } }
    }]
  })
}

resource "aws_iam_role_policy" "partner" {
  name = "partner"
  role = aws_iam_role.partner.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.jobs.arn
      Condition = { IpAddress = { "aws:SourceIp" = "203.0.113.0/24" } }
    }]
  })
}

# ---- a user and a group ---------------------------------------------------------------------

resource "aws_iam_user" "ci" {
  name = "ci"
}

resource "aws_iam_user_policy" "ci" {
  name = "ci"
  user = aws_iam_user.ci.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.deployer.arn }]
  })
}

resource "aws_iam_group" "ops" {
  name = "ops"
}

resource "aws_iam_group_policy" "ops" {
  name  = "ops"
  group = aws_iam_group.ops.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sqs:ReceiveMessage", Resource = "*" }]
  })
}

resource "aws_iam_user_group_membership" "ci" {
  user   = aws_iam_user.ci.name
  groups = [aws_iam_group.ops.name]
}
