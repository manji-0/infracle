# aws-serverless: findings

Headline: Lambda, SQS and SNS map correctly (region placement, queue senders, event-source reader, SNS -> SQS subscription) once two mock values are fixed by `fixstate.py`. API Gateway and DynamoDB are `// not modeled`, so the generated model misses 2 of PlaceOrder's 6 single points of failure. No view draws the message flow.

| # | Expectation | What infracle produced | Verdict |
|---|---|---|---|
| E1 | API Gateway HTTP API, regional | `// not modeled: aws_apigatewayv2_api.http` plus integration, routes, stage | out of scope (T1 rule) |
| E2 | Lambda api, regional | `LambdaFunctionFnApi: Lambda = { ..., in: ApNortheast1 }` | ok |
| E3 | Lambda worker | `LambdaFunctionFnWorker: Lambda = { in: ApNortheast1, fulfils: [SqsQueueOrdersReaders] }` | ok (after fixstate) |
| E4 | DynamoDB | `// not modeled: aws_dynamodb_table.orders` (a `DynamoDb` preset exists) | out of scope |
| E5 | SQS orders | `SqsQueueOrders: Component = { type: "queue", in: ApNortheast1 }`, no SLA; `avail --basis sla` is not decided | gap: import, minor (S3b specifies `Component`; inconsistent with Lambda's preset) |
| E5b | DLQ as redrive target | `SqsQueueDlq ... deliversTo: []`, note, `OrphanComponent` | out of scope (S3b) |
| E6 | SNS topic | `Component = { type: "topic" }`, no SLA | gap: import, minor |
| E8-E10 | all regional; region is a SPOF | `tolerates(PlaceOrder, 1): unmet counterexample {ApNortheast1}` | ok |
| E11 | each managed service is a SPOF | cuts `{HttpApi} {LambdaFunctionFnApi} {OrdersTable} {SnsTopicOrderEvents} {SqsQueueOrders}` (HttpApi, OrdersTable by hand) | ok for what was imported |
| E13 | api -> SQS -> worker | `senders: [LambdaFunctionFnApi], deliversTo: [SqsQueueOrdersReaders]` correct; no view draws it | gap: diagram |
| E14 | SNS fans out to SQS | queue `fulfils: [SnsTopicOrderEventsReaders]` correct; no line in any view | gap: diagram |
| E17 | survives one zone | met | ok |

Mock notes: IAM policies use `jsonencode` (the mocked `aws_iam_policy_document.json` is not JSON); `aws_lambda_permission.source_arn` dropped (made-up `execution_arn`); `fixstate.py` sets `aws_iam_role.id` to the role name (otherwise `senders: []`) and `aws_lambda_event_source_mapping.function_arn` (otherwise no reader).
