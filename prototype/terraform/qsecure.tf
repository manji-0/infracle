# S3b (docs/compromise.md): queues, topics, Lambda functions and the IAM policies that let parts
# send to them, beside the AWS shop of secure.tf. make_qsecure_state.py joins this plan to
# secure.tfstate.json; the resources here refer to secure's by their ids, and the script gives
# secure's app, batch and reports instances the instance profiles below.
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
locals {
  account = "111122223333"
  # secure.tfstate.json's ids.
  vpc     = "vpc-shop"
  private = ["subnet-private-a", "subnet-private-c"]
  ec2_trust = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  lambda_trust = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

# ---- channels ---------------------------------------------------------------------------------

# The jobs the API servers (secure's app) put in, read by the worker function.
resource "aws_sqs_queue" "jobs" { name = "jobs" }
# The results the worker writes, read by the reporter function.
resource "aws_sqs_queue" "results" { name = "results" }
# The order events batch publishes. The topic keeps its default policy.
resource "aws_sns_topic" "orders" { name = "orders" }
# The audit queue the topic delivers to: anyone may send, on the condition that the topic sends.
resource "aws_sqs_queue" "audit" { name = "audit" }
resource "aws_sqs_queue_policy" "audit" {
  queue_url = aws_sqs_queue.audit.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.audit.arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_sns_topic.orders.arn } }
    }]
  })
}
# A queue anyone may send to, with no condition: a web form's intake.
resource "aws_sqs_queue" "open" { name = "open" }
resource "aws_sqs_queue_policy" "open" {
  queue_url = aws_sqs_queue.open.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = {
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = ["sqs:SendMessage"]
      Resource  = "arn:aws:sqs:ap-northeast-1:111122223333:open"
    }
  })
}
# A queue another account sends to.
resource "aws_sqs_queue" "partner_in" { name = "partner-in" }
resource "aws_sqs_queue_policy" "partner_in" {
  queue_url = aws_sqs_queue.partner_in.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::444455556666:root" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.partner_in.arn
    }]
  })
}
# A queue with no policy and no reader.
resource "aws_sqs_queue" "orphan" { name = "orphan" }

resource "aws_sns_topic_subscription" "orders_audit" {
  topic_arn = aws_sns_topic.orders.arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.audit.arn
}
resource "aws_sns_topic_subscription" "orders_notifier" {
  topic_arn = aws_sns_topic.orders.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.notifier.arn
}
resource "aws_sns_topic_subscription" "orders_partner" {
  topic_arn              = aws_sns_topic.orders.arn
  protocol               = "https"
  endpoint               = "https://hooks.partner.example/orders"
  endpoint_auto_confirms = true
}

# ---- functions --------------------------------------------------------------------------------

# The worker runs in the VPC, behind a group that allows nothing in.
resource "aws_security_group" "worker" {
  name   = "worker"
  vpc_id = local.vpc
}
resource "aws_lambda_function" "worker" {
  function_name = "worker"
  role          = aws_iam_role.worker.arn
  runtime       = "python3.13"
  handler       = "main.handler"
  s3_bucket     = "shop-artifacts"
  s3_key        = "worker.zip"
  vpc_config {
    subnet_ids         = local.private
    security_group_ids = [aws_security_group.worker.id]
  }
}
resource "aws_lambda_function" "reporter" {
  function_name = "reporter"
  role          = aws_iam_role.reporter.arn
  runtime       = "python3.13"
  handler       = "main.handler"
  s3_bucket     = "shop-artifacts"
  s3_key        = "reporter.zip"
}
resource "aws_lambda_function" "notifier" {
  function_name = "notifier"
  role          = aws_iam_role.notifier.arn
  runtime       = "python3.13"
  handler       = "main.handler"
  s3_bucket     = "shop-artifacts"
  s3_key        = "notifier.zip"
}
resource "aws_lambda_function" "auditor" {
  function_name = "auditor"
  role          = aws_iam_role.consumer.arn
  runtime       = "python3.13"
  handler       = "main.handler"
  s3_bucket     = "shop-artifacts"
  s3_key        = "auditor.zip"
}
resource "aws_lambda_function" "intake" {
  function_name = "intake"
  role          = aws_iam_role.consumer.arn
  runtime       = "python3.13"
  handler       = "main.handler"
  s3_bucket     = "shop-artifacts"
  s3_key        = "intake.zip"
}
resource "aws_lambda_function" "partner_sync" {
  function_name = "partner-sync"
  role          = aws_iam_role.consumer.arn
  runtime       = "python3.13"
  handler       = "main.handler"
  s3_bucket     = "shop-artifacts"
  s3_key        = "partner-sync.zip"
}
resource "aws_lambda_permission" "notifier_from_orders" {
  statement_id  = "orders"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.notifier.function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.orders.arn
}

# The function is named by its name in one mapping and by its ARN in another.
resource "aws_lambda_event_source_mapping" "worker_jobs" {
  event_source_arn = aws_sqs_queue.jobs.arn
  function_name    = aws_lambda_function.worker.function_name
}
resource "aws_lambda_event_source_mapping" "reporter_results" {
  event_source_arn = aws_sqs_queue.results.arn
  function_name    = aws_lambda_function.reporter.arn
}
resource "aws_lambda_event_source_mapping" "auditor_audit" {
  event_source_arn = aws_sqs_queue.audit.arn
  function_name    = aws_lambda_function.auditor.function_name
}
resource "aws_lambda_event_source_mapping" "intake_open" {
  event_source_arn = aws_sqs_queue.open.arn
  function_name    = aws_lambda_function.intake.function_name
}
resource "aws_lambda_event_source_mapping" "partner_sync_in" {
  event_source_arn = aws_sqs_queue.partner_in.arn
  function_name    = aws_lambda_function.partner_sync.function_name
}

# ---- IAM --------------------------------------------------------------------------------------

# secure's app instances: an inline policy that sends to jobs.
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = local.ec2_trust
}
resource "aws_iam_instance_profile" "app" {
  name = "app"
  role = aws_iam_role.app.name
}
resource "aws_iam_role_policy" "app_send" {
  name = "send-jobs"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.jobs.arn }]
  })
}

# secure's batch instance: a customer managed policy that publishes to orders.
resource "aws_iam_role" "batch" {
  name               = "batch"
  assume_role_policy = local.ec2_trust
}
resource "aws_iam_instance_profile" "batch" {
  name = "batch"
  role = aws_iam_role.batch.name
}
resource "aws_iam_policy" "publish_orders" {
  name = "publish-orders"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sns:Publish"], Resource = [aws_sns_topic.orders.arn] }]
  })
}
resource "aws_iam_role_policy_attachment" "batch_publish" {
  role       = aws_iam_role.batch.name
  policy_arn = aws_iam_policy.publish_orders.arn
}

# secure's reports instance: every SQS action on every queue, but not sending to jobs.
resource "aws_iam_role" "reports" {
  name               = "reports"
  assume_role_policy = local.ec2_trust
}
resource "aws_iam_instance_profile" "reports" {
  name = "reports"
  role = aws_iam_role.reports.name
}
resource "aws_iam_role_policy" "reports_sqs" {
  name = "sqs"
  role = aws_iam_role.reports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "sqs:*", Resource = "*" },
      { Effect = "Deny", Action = "sqs:SendMessage", Resource = "arn:aws:sqs:ap-northeast-1:111122223333:jobs" },
    ]
  })
}

# The worker function: the AWS managed policy for reading SQS, and sending to the queues whose
# names begin with "result", by an action wildcard.
resource "aws_iam_role" "worker" {
  name               = "worker"
  assume_role_policy = local.lambda_trust
}
resource "aws_iam_role_policy_attachment" "worker_sqs" {
  role       = aws_iam_role.worker.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole"
}
resource "aws_iam_role_policy" "worker_results" {
  name = "send-results"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sqs:Send*", Resource = "arn:aws:sqs:ap-northeast-1:111122223333:result*" }]
  })
}

# The reporter function: an AWS managed policy whose content this reading does not know.
resource "aws_iam_role" "reporter" {
  name               = "reporter"
  assume_role_policy = local.lambda_trust
}
resource "aws_iam_role_policy_attachment" "reporter_sqs" {
  role       = aws_iam_role.reporter.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole"
}
resource "aws_iam_role_policy_attachment" "reporter_insights" {
  role       = aws_iam_role.reporter.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLambdaInsightsExecutionRolePolicy"
}

# The notifier function, outside the VPC, sends to results.
resource "aws_iam_role" "notifier" {
  name               = "notifier"
  assume_role_policy = local.lambda_trust
}
resource "aws_iam_role_policy" "notifier_results" {
  name = "send-results"
  role = aws_iam_role.notifier.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.results.arn }]
  })
}

# The other functions share one role, which sends nothing.
resource "aws_iam_role" "consumer" {
  name               = "consumer"
  assume_role_policy = local.lambda_trust
}

# A role no part of the state takes (a deploy pipeline's): the AWS managed policy that allows every
# SQS action, and publishing to orders.
resource "aws_iam_role" "ci" {
  name = "ci"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::111122223333:root" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy_attachment" "ci_sqs" {
  role       = aws_iam_role.ci.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSQSFullAccess"
}
resource "aws_iam_role_policy" "ci_publish" {
  name = "publish-orders"
  role = aws_iam_role.ci.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sns:Publish", Resource = aws_sns_topic.orders.arn }]
  })
}
