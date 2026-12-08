# aws-serverless: what an architect expects

Written before any infracle output was read.

## System

An order API. A client calls an API Gateway HTTP API. API Gateway invokes the `api` Lambda
function. The function writes the order to a DynamoDB table and sends a message to the SQS
queue `orders`. It also publishes an "order placed" event to the SNS topic `order-events`.
The topic fans out to the same queue. A second Lambda function, `worker`, consumes the queue
through an event source mapping and updates the table. Failed messages go to a dead-letter
queue after 5 receives. Region: ap-northeast-1. No VPC.

## Components and where they sit

| # | Component | Placement |
|---|---|---|
| E1 | API Gateway HTTP API `orders` | Region ap-northeast-1. Managed, multi-AZ. Not in a zone. |
| E2 | Lambda `api` | Region ap-northeast-1. Not in a VPC, not in a zone. |
| E3 | Lambda `worker` | Region ap-northeast-1. Not in a VPC, not in a zone. |
| E4 | DynamoDB table `orders` | Region ap-northeast-1. Replicated across 3 AZs by AWS. |
| E5 | SQS queue `orders` (and DLQ `orders-dlq`) | Region ap-northeast-1. Managed, multi-AZ. |
| E6 | SNS topic `order-events` | Region ap-northeast-1. Managed, multi-AZ. |
| E7 | IAM roles and policies | Global control plane. Not a runtime dependency of a request. Not drawn as a box. |

## Redundancy

- E8: Every runtime component is a regional managed service. AWS spreads each over the
  region's AZs. None is N-of-M in the configuration. The user cannot express or change it.
- E9: No component sits in a single zone. There is no zone-level single point of failure.

## Single points of failure

- E10: The region ap-northeast-1 is a single point of failure for every path.
- E11: Each managed service (API Gateway, Lambda, DynamoDB, SQS, SNS) is a single point of
  failure for the paths that use it, at the regional-service level. There is no second copy.

## Request paths

- E12: Synchronous: client (internet) → API Gateway → Lambda `api` → DynamoDB.
- E13: Asynchronous: Lambda `api` → SQS `orders` → Lambda `worker` → DynamoDB.
- E14: Fan-out: Lambda `api` → SNS `order-events` → SQS `orders` → Lambda `worker`.
- E15: API Gateway depends on Lambda `api` (integration). The order service needs both.

## Egress

- E16: No NAT, no internet gateway, no VPC. Lambda reaches DynamoDB, SQS and SNS through
  AWS public service endpoints. The only internet-facing edge is the API Gateway endpoint.

## Loss of one zone

- E17: The service survives the loss of any one zone. Nothing is zonal.

## Messaging and compromise (S3b)

- E18: Senders of queue `orders`: Lambda `api` (its identity policy allows `sqs:SendMessage`)
  and the topic, through its subscription. Readers: Lambda `worker`.
- E19: Senders of topic `order-events`: Lambda `api` (its identity policy allows `sns:Publish`).
  Readers: the queue.
- E20: Lambda `worker` is not a sender of anything. Its managed policy
  `AWSLambdaSQSQueueExecutionRole` grants receive, not send.
