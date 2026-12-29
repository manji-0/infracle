# Every form in which somebody may call through Amazon API Gateway (docs/callers.md, Specification of P54c). One function
# for each form, so that a check of one says how that form is read. Written for the checks: this is no system to copy.
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "~> 6.0" } }
}
provider "aws" { region = "ap-northeast-1" }

locals {
  account = "111111111111"
  calls   = "arn:aws:apigateway:ap-northeast-1:lambda:path/2015-03-31/functions"
  # One function for each form.
  functions = toset([
    "open", "keyed", "iam", "token", "gate", "guarded", "quick", # an HTTP API
    "manual", "socket",                                          # a stage that waits for a deployment, a WebSocket API
    "rest_open", "rest_iam", "rest_policy", "rest_pool", "rest_gate", "rest_guarded", "stage_blue", "private",
    "doc_open", "doc_iam", "doc_token", # OpenAPI documents
    "worker", "news", "gone", "idle",   # behind a queue and a topic, a permission of a lost API
  ])
  trust = { for s in ["ec2", "lambda", "apigateway"] : s => jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "${s}.amazonaws.com" }, Action = "sts:AssumeRole" }]
  }) }
}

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

# ---- an HTTP API that deploys by itself -----------------------------------------------------------
resource "aws_apigatewayv2_api" "web" {
  name          = "web"
  protocol_type = "HTTP"
}
resource "aws_apigatewayv2_stage" "web" {
  api_id      = aws_apigatewayv2_api.web.id
  name        = "$default"
  auto_deploy = true
}
resource "aws_apigatewayv2_integration" "web" {
  for_each               = toset(["open", "keyed", "iam", "token", "guarded"])
  api_id                 = aws_apigatewayv2_api.web.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.fn[each.key].invoke_arn
  payload_format_version = "2.0"
}
resource "aws_apigatewayv2_authorizer" "jwt" {
  api_id           = aws_apigatewayv2_api.web.id
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  name             = "jwt"
  jwt_configuration {
    audience = ["shop"]
    issuer   = "https://login.example.com"
  }
}
resource "aws_apigatewayv2_authorizer" "gate" {
  api_id                            = aws_apigatewayv2_api.web.id
  authorizer_type                   = "REQUEST"
  authorizer_uri                    = aws_lambda_function.fn["gate"].invoke_arn
  authorizer_payload_format_version = "2.0"
  name                              = "gate"
}
resource "aws_apigatewayv2_route" "open" {
  api_id    = aws_apigatewayv2_api.web.id
  route_key = "GET /open"
  target    = "integrations/${aws_apigatewayv2_integration.web["open"].id}"
}
# "authorization_type" is NONE where nothing is asked for, and an API key is no authorization.
resource "aws_apigatewayv2_route" "keyed" {
  api_id             = aws_apigatewayv2_api.web.id
  route_key          = "GET /keyed"
  api_key_required   = true
  authorization_type = "NONE"
  target             = "integrations/${aws_apigatewayv2_integration.web["keyed"].id}"
}
resource "aws_apigatewayv2_route" "iam" {
  api_id             = aws_apigatewayv2_api.web.id
  route_key          = "POST /iam"
  authorization_type = "AWS_IAM"
  target             = "integrations/${aws_apigatewayv2_integration.web["iam"].id}"
}
resource "aws_apigatewayv2_route" "token" {
  api_id             = aws_apigatewayv2_api.web.id
  route_key          = "GET /token"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
  target             = "integrations/${aws_apigatewayv2_integration.web["token"].id}"
}
resource "aws_apigatewayv2_route" "guarded" {
  api_id             = aws_apigatewayv2_api.web.id
  route_key          = "GET /guarded"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.gate.id
  target             = "integrations/${aws_apigatewayv2_integration.web["guarded"].id}"
}
resource "aws_lambda_permission" "web" {
  for_each      = toset(["open", "keyed", "iam", "token", "guarded", "gate"])
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn[each.key].function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "arn:aws:execute-api:ap-northeast-1:111111111111:${aws_apigatewayv2_api.web.id}/*/*"
}
# A quick create: a route $default, an integration and a stage that are in no resource.
resource "aws_apigatewayv2_api" "quick" {
  name          = "quick"
  protocol_type = "HTTP"
  target        = aws_lambda_function.fn["quick"].arn
}

# ---- a stage that waits for a deployment: what it runs may ask for nothing -----------------------
resource "aws_apigatewayv2_api" "manual" {
  name          = "manual"
  protocol_type = "HTTP"
}
resource "aws_apigatewayv2_stage" "manual" {
  api_id      = aws_apigatewayv2_api.manual.id
  name        = "prod"
  auto_deploy = false
}
resource "aws_apigatewayv2_integration" "manual" {
  api_id           = aws_apigatewayv2_api.manual.id
  integration_type = "AWS_PROXY"
  integration_uri  = aws_lambda_function.fn["manual"].invoke_arn
}
resource "aws_apigatewayv2_route" "manual" {
  api_id             = aws_apigatewayv2_api.manual.id
  route_key          = "$default"
  authorization_type = "AWS_IAM"
  target             = "integrations/${aws_apigatewayv2_integration.manual.id}"
}

# ---- a WebSocket API: $connect asks for all of its routes -----------------------------------------
resource "aws_apigatewayv2_api" "socket" {
  name                       = "socket"
  protocol_type              = "WEBSOCKET"
  route_selection_expression = "$request.body.action"
}
resource "aws_apigatewayv2_stage" "socket" {
  api_id      = aws_apigatewayv2_api.socket.id
  name        = "prod"
  auto_deploy = true
}
resource "aws_apigatewayv2_integration" "socket" {
  api_id           = aws_apigatewayv2_api.socket.id
  integration_type = "AWS_PROXY"
  integration_uri  = aws_lambda_function.fn["socket"].invoke_arn
}
resource "aws_apigatewayv2_route" "connect" {
  api_id             = aws_apigatewayv2_api.socket.id
  route_key          = "$connect"
  authorization_type = "AWS_IAM"
  target             = "integrations/${aws_apigatewayv2_integration.socket.id}"
}
resource "aws_apigatewayv2_route" "say" {
  api_id             = aws_apigatewayv2_api.socket.id
  route_key          = "say"
  authorization_type = "NONE"
  target             = "integrations/${aws_apigatewayv2_integration.socket.id}"
}

# ---- a REST API -------------------------------------------------------------------------------------
locals {
  # The path, what the method asks for, and the function that it calls.
  methods = {
    open    = { asks = "NONE", calls = "rest_open" }
    iam     = { asks = "AWS_IAM", calls = "rest_iam" }
    pool    = { asks = "COGNITO_USER_POOLS", calls = "rest_pool" }
    guarded = { asks = "CUSTOM", calls = "rest_guarded" }
  }
  authorizers = { pool = aws_api_gateway_authorizer.pool.id, guarded = aws_api_gateway_authorizer.gate.id }
}
resource "aws_api_gateway_rest_api" "shop" {
  name = "shop"
  endpoint_configuration { types = ["REGIONAL"] }
}
resource "aws_api_gateway_resource" "shop" {
  for_each    = toset(concat(keys(local.methods), ["queue", "topic"]))
  rest_api_id = aws_api_gateway_rest_api.shop.id
  parent_id   = aws_api_gateway_rest_api.shop.root_resource_id
  path_part   = each.key
}
resource "aws_api_gateway_authorizer" "pool" {
  name          = "pool"
  type          = "COGNITO_USER_POOLS"
  rest_api_id   = aws_api_gateway_rest_api.shop.id
  provider_arns = ["arn:aws:cognito-idp:ap-northeast-1:111111111111:userpool/ap-northeast-1_Ab12cd34E"]
}
resource "aws_api_gateway_authorizer" "gate" {
  name           = "gate"
  type           = "TOKEN"
  rest_api_id    = aws_api_gateway_rest_api.shop.id
  authorizer_uri = aws_lambda_function.fn["rest_gate"].invoke_arn
}
resource "aws_api_gateway_method" "shop" {
  for_each      = local.methods
  rest_api_id   = aws_api_gateway_rest_api.shop.id
  resource_id   = aws_api_gateway_resource.shop[each.key].id
  http_method   = "POST"
  authorization = each.value.asks
  authorizer_id = lookup(local.authorizers, each.key, null)
}
resource "aws_api_gateway_integration" "shop" {
  for_each                = local.methods
  rest_api_id             = aws_api_gateway_rest_api.shop.id
  resource_id             = aws_api_gateway_resource.shop[each.key].id
  http_method             = aws_api_gateway_method.shop[each.key].http_method
  type                    = "AWS_PROXY"
  integration_http_method = "POST"
  uri                     = aws_lambda_function.fn[each.value.calls].invoke_arn
}
resource "aws_lambda_permission" "shop" {
  for_each      = toset(["rest_open", "rest_iam", "rest_pool", "rest_guarded", "rest_gate"])
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn[each.key].function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "arn:aws:execute-api:ap-northeast-1:111111111111:${aws_api_gateway_rest_api.shop.id}/*/*"
}

# A queue by its path, and a topic by a parameter, with a role that API Gateway takes.
resource "aws_iam_role" "sends" {
  name               = "sends"
  assume_role_policy = local.trust["apigateway"]
}
resource "aws_sqs_queue" "jobs" { name = "jobs" }
resource "aws_sns_topic" "news" { name = "news" }
resource "aws_api_gateway_method" "sends" {
  for_each      = toset(["queue", "topic"])
  rest_api_id   = aws_api_gateway_rest_api.shop.id
  resource_id   = aws_api_gateway_resource.shop[each.key].id
  http_method   = "POST"
  authorization = "NONE"
}
resource "aws_api_gateway_integration" "queue" {
  rest_api_id             = aws_api_gateway_rest_api.shop.id
  resource_id             = aws_api_gateway_resource.shop["queue"].id
  http_method             = aws_api_gateway_method.sends["queue"].http_method
  type                    = "AWS"
  integration_http_method = "POST"
  credentials             = aws_iam_role.sends.arn
  uri                     = "arn:aws:apigateway:ap-northeast-1:sqs:path/${local.account}/${aws_sqs_queue.jobs.name}"
  request_parameters      = { "integration.request.header.Content-Type" = "'application/x-www-form-urlencoded'" }
  request_templates       = { "application/json" = "Action=SendMessage&MessageBody=$input.body" }
}
resource "aws_api_gateway_integration" "topic" {
  rest_api_id             = aws_api_gateway_rest_api.shop.id
  resource_id             = aws_api_gateway_resource.shop["topic"].id
  http_method             = aws_api_gateway_method.sends["topic"].http_method
  type                    = "AWS"
  integration_http_method = "POST"
  credentials             = aws_iam_role.sends.arn
  uri                     = "arn:aws:apigateway:ap-northeast-1:sns:action/Publish"
  request_parameters = {
    "integration.request.querystring.TopicArn" = "'${aws_sns_topic.news.arn}'"
    "integration.request.querystring.Message"  = "method.request.body"
  }
}
resource "aws_lambda_event_source_mapping" "jobs" {
  event_source_arn = aws_sqs_queue.jobs.arn
  function_name    = aws_lambda_function.fn["worker"].arn
}
resource "aws_sns_topic_subscription" "news" {
  topic_arn = aws_sns_topic.news.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.fn["news"].arn
}

# An API with a resource policy: with AWS_IAM its Allow is enough. One function is named by a stage variable.
resource "aws_api_gateway_rest_api" "policy" {
  name = "policy"
  endpoint_configuration { types = ["REGIONAL"] }
}
resource "aws_api_gateway_rest_api_policy" "policy" {
  rest_api_id = aws_api_gateway_rest_api.policy.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "execute-api:Invoke", Resource = "execute-api:/*" }]
  })
}
resource "aws_api_gateway_resource" "policy" {
  for_each    = toset(["policy", "blue"])
  rest_api_id = aws_api_gateway_rest_api.policy.id
  parent_id   = aws_api_gateway_rest_api.policy.root_resource_id
  path_part   = each.key
}
resource "aws_api_gateway_method" "policy" {
  for_each      = aws_api_gateway_resource.policy
  rest_api_id   = aws_api_gateway_rest_api.policy.id
  resource_id   = each.value.id
  http_method   = "ANY"
  authorization = "AWS_IAM"
}
resource "aws_api_gateway_integration" "policy" {
  for_each                = aws_api_gateway_method.policy
  rest_api_id             = aws_api_gateway_rest_api.policy.id
  resource_id             = each.value.resource_id
  http_method             = each.value.http_method
  type                    = "AWS_PROXY"
  integration_http_method = "POST"
  uri = each.key == "policy" ? aws_lambda_function.fn["rest_policy"].invoke_arn : (
    "${local.calls}/arn:aws:lambda:ap-northeast-1:${local.account}:function:stage-$${stageVariables.colour}/invocations"
  )
}

resource "aws_api_gateway_rest_api" "private" {
  name = "private"
  endpoint_configuration {
    types            = ["PRIVATE"]
    vpc_endpoint_ids = ["vpce-0123456789abcdef0"]
  }
}
resource "aws_api_gateway_method" "private" {
  rest_api_id   = aws_api_gateway_rest_api.private.id
  resource_id   = aws_api_gateway_rest_api.private.root_resource_id
  http_method   = "GET"
  authorization = "NONE"
}
resource "aws_api_gateway_integration" "private" {
  rest_api_id             = aws_api_gateway_rest_api.private.id
  resource_id             = aws_api_gateway_rest_api.private.root_resource_id
  http_method             = aws_api_gateway_method.private.http_method
  type                    = "AWS_PROXY"
  integration_http_method = "POST"
  uri                     = aws_lambda_function.fn["private"].invoke_arn
}

# ---- OpenAPI documents -------------------------------------------------------------------------------
resource "aws_apigatewayv2_api" "document" {
  name          = "document"
  protocol_type = "HTTP"
  body = jsonencode({
    openapi = "3.0.1"
    info    = { title = "document", version = "1.0" }
    paths = {
      "/open" = { get = { "x-amazon-apigateway-integration" = {
      type = "aws_proxy", httpMethod = "POST", payloadFormatVersion = "2.0", uri = "${local.calls}/${aws_lambda_function.fn["doc_open"].arn}/invocations" } } }
      "/iam" = { x-amazon-apigateway-any-method = { security = [{ sigv4 = [] }], "x-amazon-apigateway-integration" = {
      type = "aws_proxy", httpMethod = "POST", payloadFormatVersion = "2.0", uri = "${local.calls}/${aws_lambda_function.fn["doc_iam"].arn}/invocations" } } }
      "/token" = { get = { security = [{ jwt = [] }], "x-amazon-apigateway-integration" = {
      type = "aws_proxy", httpMethod = "POST", payloadFormatVersion = "2.0", uri = "${local.calls}/${aws_lambda_function.fn["doc_token"].arn}/invocations" } } }
    }
    components = { securitySchemes = {
      sigv4 = { type = "apiKey", name = "Authorization", in = "header", "x-amazon-apigateway-authtype" = "awsSigv4" }
      jwt = { type = "oauth2", "x-amazon-apigateway-authorizer" = {
      type = "jwt", identitySource = "$request.header.Authorization", jwtConfiguration = { issuer = "https://login.example.com", audience = ["shop"] } } }
    } }
  })
}
resource "aws_apigatewayv2_stage" "document" {
  api_id      = aws_apigatewayv2_api.document.id
  name        = "$default"
  auto_deploy = true
}

# ---- to machines in a VPC -----------------------------------------------------------------------------
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "private" {
  for_each          = { a = "10.0.1.0/24", c = "10.0.2.0/24" }
  vpc_id            = aws_vpc.main.id
  cidr_block        = each.value
  availability_zone = "ap-northeast-1${each.key}"
}
resource "aws_security_group" "link" {
  name   = "link"
  vpc_id = aws_vpc.main.id
}
resource "aws_security_group" "alb" {
  name   = "alb"
  vpc_id = aws_vpc.main.id
  ingress {
    from_port       = 80
    to_port         = 80
    protocol        = "tcp"
    security_groups = [aws_security_group.link.id]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "nlb" {
  name   = "nlb"
  vpc_id = aws_vpc.main.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.main.id
  ingress {
    from_port       = 80
    to_port         = 80
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id, aws_security_group.nlb.id]
  }
}
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = local.trust["ec2"]
}
resource "aws_iam_role_policy" "app" {
  name = "calls"
  role = aws_iam_role.app.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "execute-api:Invoke",
    Resource = "arn:aws:execute-api:ap-northeast-1:111111111111:${aws_apigatewayv2_api.web.id}/*/POST/iam" }]
  })
}
resource "aws_iam_instance_profile" "app" {
  name = "app"
  role = aws_iam_role.app.name
}
# Behind the Application Load Balancer, behind the Network Load Balancer, and behind none.
resource "aws_instance" "app" {
  for_each               = toset(["linked", "classic", "caller"])
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.private["a"].id
  availability_zone      = "ap-northeast-1a"
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = each.key == "caller" ? aws_iam_instance_profile.app.name : null
}
resource "aws_lb" "front" {
  for_each           = { application = "alb", network = "nlb" }
  name               = each.value
  internal           = true
  load_balancer_type = each.key
  subnets            = [for s in aws_subnet.private : s.id]
  security_groups    = [each.key == "application" ? aws_security_group.alb.id : aws_security_group.nlb.id]
}
resource "aws_lb_target_group" "app" {
  for_each    = { application = "HTTP", network = "TCP" }
  name        = "app-${each.key}"
  port        = 80
  protocol    = each.value
  target_type = "instance"
  vpc_id      = aws_vpc.main.id
}
resource "aws_lb_target_group_attachment" "app" {
  for_each         = { application = "linked", network = "classic" }
  target_group_arn = aws_lb_target_group.app[each.key].arn
  target_id        = aws_instance.app[each.value].id
}
resource "aws_lb_listener" "front" {
  for_each          = { application = "HTTP", network = "TCP" }
  load_balancer_arn = aws_lb.front[each.key].arn
  port              = 80
  protocol          = each.value
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app[each.key].arn
  }
}
resource "aws_apigatewayv2_vpc_link" "main" {
  name               = "main"
  subnet_ids         = [for s in aws_subnet.private : s.id]
  security_group_ids = [aws_security_group.link.id]
}
resource "aws_apigatewayv2_integration" "linked" {
  api_id             = aws_apigatewayv2_api.web.id
  integration_type   = "HTTP_PROXY"
  integration_method = "ANY"
  connection_type    = "VPC_LINK"
  connection_id      = aws_apigatewayv2_vpc_link.main.id
  integration_uri    = aws_lb_listener.front["application"].arn
}
resource "aws_apigatewayv2_route" "linked" {
  api_id    = aws_apigatewayv2_api.web.id
  route_key = "ANY /linked"
  target    = "integrations/${aws_apigatewayv2_integration.linked.id}"
}
resource "aws_api_gateway_vpc_link" "classic" {
  name        = "classic"
  target_arns = [aws_lb.front["network"].arn]
}
resource "aws_api_gateway_method" "classic" {
  rest_api_id   = aws_api_gateway_rest_api.shop.id
  resource_id   = aws_api_gateway_rest_api.shop.root_resource_id
  http_method   = "GET"
  authorization = "NONE"
}
resource "aws_api_gateway_integration" "classic" {
  rest_api_id             = aws_api_gateway_rest_api.shop.id
  resource_id             = aws_api_gateway_rest_api.shop.root_resource_id
  http_method             = aws_api_gateway_method.classic.http_method
  type                    = "HTTP_PROXY"
  integration_http_method = "GET"
  uri                     = "http://internal.example.com/"
  connection_type         = "VPC_LINK"
  connection_id           = aws_api_gateway_vpc_link.classic.id
}

# ---- what is of no API of the state ----------------------------------------------------------------
resource "aws_lambda_permission" "gone" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["gone"].function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "arn:aws:execute-api:ap-northeast-1:111111111111:zz9plural/*/*"
}
