# Every form in which somebody may call a function of AWS (docs/callers.md, Decision 5 and Implemented (P54b)). One
# function for each form, so that a check of one says how that form is read. Written for the checks: this is no system
# to copy.
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "~> 6.0" } }
}
provider "aws" { region = "ap-northeast-1" }

locals {
  account = "111111111111"
  partner = "444455556666"
  # One function for each form of a call.
  functions = toset([
    "open_url", "console_url", "partner_url", "closed_url", # URLs
    "direct", "alias", "adds", "partner", "org", "flow",    # rights and named principals
    "bucket", "rule", "anyones_rule", "ci",                 # services and a login from outside
    "news", "old_news", "stream", "jobs", "balanced", "edge", "idle",
  ])
  trust = { for s in ["ec2", "lambda", "states"] : s => jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "${s}.amazonaws.com" }, Action = "sts:AssumeRole" }]
  }) }
}

# ---- the functions ----------------------------------------------------------------------------
resource "aws_iam_role" "fn" {
  name               = "fn"
  assume_role_policy = local.trust["lambda"]
}
resource "aws_lambda_function" "fn" {
  for_each      = local.functions
  function_name = replace(each.key, "_", "-")
  role          = aws_iam_role.fn.arn
  handler       = "index.handler"
  runtime       = "nodejs22.x"
  filename      = "fn.zip"
}

# ---- URLs ---------------------------------------------------------------------------------------
# As the console writes it: open, with the two permissions of October 2025.
resource "aws_lambda_function_url" "open" {
  function_name      = aws_lambda_function.fn["open_url"].function_name
  authorization_type = "NONE"
}
resource "aws_lambda_permission" "open_url" {
  statement_id           = "FunctionURLAllowPublicAccess"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.fn["open_url"].function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}
resource "aws_lambda_permission" "open_url_invoke" {
  statement_id             = "FunctionURLAllowInvokeAction"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.fn["open_url"].function_name
  principal                = "*"
  invoked_via_function_url = true
}
# Open, and its permission is in no resource.
resource "aws_lambda_function_url" "console" {
  function_name      = aws_lambda_function.fn["console_url"].function_name
  authorization_type = "NONE"
}
# On an alias, for one other account.
resource "aws_lambda_alias" "partner" {
  name             = "live"
  function_name    = aws_lambda_function.fn["partner_url"].function_name
  function_version = "$LATEST"
}
resource "aws_lambda_function_url" "partner" {
  function_name      = aws_lambda_function.fn["partner_url"].function_name
  qualifier          = aws_lambda_alias.partner.name
  authorization_type = "AWS_IAM"
}
resource "aws_lambda_permission" "partner_url" {
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.fn["partner_url"].function_name
  qualifier              = aws_lambda_alias.partner.name
  principal              = local.partner
  function_url_auth_type = "AWS_IAM"
}
# Without authorization, and the whole policy lets nobody in.
resource "aws_lambda_function_url" "closed" {
  function_name      = aws_lambda_function.fn["closed_url"].function_name
  authorization_type = "NONE"
}
resource "aws_lambda_resource_policy" "closed" {
  resource_arn = aws_lambda_function.fn["closed_url"].arn
  policy       = jsonencode({ Version = "2012-10-17", Statement = [] })
}

# ---- rights of the state ----------------------------------------------------------------------------
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = local.trust["ec2"]
}
resource "aws_iam_role_policy" "app" {
  name = "calls"
  role = aws_iam_role.app.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.fn["direct"].arn },
      { Effect = "Allow", Action = "lambda:InvokeFunction", Resource = "${aws_lambda_function.fn["alias"].arn}:live" },
      { Effect = "Allow", Action = "lambda:AddPermission", Resource = aws_lambda_function.fn["adds"].arn },
    ]
  })
}
resource "aws_iam_instance_profile" "app" {
  name = "app"
  role = aws_iam_role.app.name
}
resource "aws_iam_role" "flow" {
  name               = "flow"
  assume_role_policy = local.trust["states"]
}
resource "aws_iam_role_policy" "flow" {
  name   = "calls"
  role   = aws_iam_role.flow.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.fn["flow"].arn }] })
}
resource "aws_sfn_state_machine" "flow" {
  name       = "flow"
  role_arn   = aws_iam_role.flow.arn
  definition = jsonencode({ StartAt = "Call", States = { Call = { Type = "Task", Resource = "arn:aws:states:::lambda:invoke", End = true } } })
}
resource "aws_iam_openid_connect_provider" "ci" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}
resource "aws_iam_role" "ci" {
  name = "ci"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity"
    Principal = { Federated = aws_iam_openid_connect_provider.ci.arn } }]
  })
}
resource "aws_iam_role_policy" "ci" {
  name   = "calls"
  role   = aws_iam_role.ci.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "lambda:*", Resource = aws_lambda_function.fn["ci"].arn }] })
}

# ---- permissions ------------------------------------------------------------------------------------
resource "aws_lambda_permission" "partner" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["partner"].function_name
  principal     = local.partner
}
resource "aws_lambda_permission" "org" {
  action           = "lambda:InvokeFunction"
  function_name    = aws_lambda_function.fn["org"].function_name
  principal        = "*"
  principal_org_id = "o-1234567890"
}
resource "aws_s3_bucket" "uploads" { bucket = "function-calls-uploads" }
resource "aws_lambda_permission" "bucket" {
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.fn["bucket"].function_name
  principal      = "s3.amazonaws.com"
  source_arn     = aws_s3_bucket.uploads.arn
  source_account = local.account
}
resource "aws_s3_bucket_notification" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.fn["bucket"].arn
    events              = ["s3:ObjectCreated:*"]
  }
}
resource "aws_cloudwatch_event_rule" "nightly" {
  name                = "nightly"
  schedule_expression = "rate(1 day)"
}
resource "aws_cloudwatch_event_target" "nightly" {
  rule = aws_cloudwatch_event_rule.nightly.name
  arn  = aws_lambda_function.fn["rule"].arn
}
resource "aws_lambda_permission" "rule" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["rule"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.nightly.arn
}
# No source: a rule of any account.
resource "aws_lambda_permission" "anyones_rule" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["anyones_rule"].function_name
  principal     = "events.amazonaws.com"
}

# ---- messages ------------------------------------------------------------------------------------------
resource "aws_sns_topic" "news" { name = "news" }
resource "aws_sns_topic_subscription" "news" {
  topic_arn = aws_sns_topic.news.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.fn["news"].arn
}
resource "aws_lambda_permission" "news" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["news"].function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.news.arn
}
# The topic is in no state.
resource "aws_lambda_permission" "old_news" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["old_news"].function_name
  principal     = "sns.amazonaws.com"
  source_arn    = "arn:aws:sns:ap-northeast-1:111111111111:old-news"
}
resource "aws_kinesis_stream" "clicks" {
  name        = "clicks"
  shard_count = 1
}
resource "aws_lambda_event_source_mapping" "stream" {
  event_source_arn  = aws_kinesis_stream.clicks.arn
  function_name     = aws_lambda_function.fn["stream"].arn
  starting_position = "LATEST"
}
resource "aws_sqs_queue" "jobs" { name = "jobs" }
resource "aws_lambda_event_source_mapping" "jobs" {
  event_source_arn = aws_sqs_queue.jobs.arn
  function_name    = "${aws_lambda_function.fn["jobs"].arn}:live"
}

# ---- a load balancer, and what answers at the edge ---------------------------------------------------------
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_internet_gateway" "main" { vpc_id = aws_vpc.main.id }
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}
resource "aws_subnet" "public" {
  for_each          = { a = "10.0.0.0/24", c = "10.0.1.0/24" }
  vpc_id            = aws_vpc.main.id
  cidr_block        = each.value
  availability_zone = "ap-northeast-1${each.key}"
}
resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}
resource "aws_security_group" "lb" {
  name   = "lb"
  vpc_id = aws_vpc.main.id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
# The machine whose role calls some of the functions serves the public.
resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.main.id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "app" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public["a"].id
  availability_zone      = "ap-northeast-1a"
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.app.name
}
resource "aws_lb" "web" {
  name               = "web"
  load_balancer_type = "application"
  subnets            = [for s in aws_subnet.public : s.id]
  security_groups    = [aws_security_group.lb.id]
}
resource "aws_lb_target_group" "fn" {
  name        = "fn"
  target_type = "lambda"
}
resource "aws_lb_listener" "web" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = "arn:aws:acm:ap-northeast-1:111111111111:certificate/00000000-0000-4000-8000-000000000000"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.fn.arn
  }
}
resource "aws_lb_target_group_attachment" "fn" {
  target_group_arn = aws_lb_target_group.fn.arn
  target_id        = aws_lambda_function.fn["balanced"].arn
  depends_on       = [aws_lambda_permission.balanced]
}
resource "aws_lambda_permission" "balanced" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["balanced"].function_name
  principal     = "elasticloadbalancing.amazonaws.com"
  source_arn    = aws_lb_target_group.fn.arn
}
# CloudFront calls a function at the edge and asks for no permission on it.
resource "aws_cloudfront_distribution" "site" {
  enabled = true
  origin {
    domain_name = "origin.example.com"
    origin_id   = "site"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    target_origin_id       = "site"
    viewer_protocol_policy = "https-only"
    lambda_function_association {
      event_type = "viewer-request"
      lambda_arn = "${aws_lambda_function.fn["edge"].arn}:7"
    }
  }
  restrictions {
    geo_restriction { restriction_type = "none" }
  }
  viewer_certificate { cloudfront_default_certificate = true }
}
