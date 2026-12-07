# aws-static-site: what an architect expects

Written before any infracle output was read.

## System

A static web site `www.example.jp` (and the apex `example.jp`). A private S3 bucket in
ap-northeast-1 holds the files. A CloudFront distribution serves them, and reads the bucket
through an origin access control (OAC). The bucket policy allows only that distribution. A
Route 53 public hosted zone holds alias A and AAAA records that point at the distribution. An
ACM certificate in us-east-1 (the region CloudFront requires) is attached to the distribution.
It is validated by DNS records in the same hosted zone. A second provider configuration with
alias `us_east_1` creates the certificate.

## Components and where they sit

| # | Component | Placement |
|---|---|---|
| E1 | CloudFront distribution | Global edge network. Not in any region or zone. |
| E2 | S3 bucket `site` | Region ap-northeast-1. Stored across at least 3 AZs by AWS. |
| E3 | Route 53 hosted zone `example.jp` and its alias records | Global (Route 53 data plane). |
| E4 | ACM certificate | Region us-east-1 (by provider alias). |
| E5 | OAC, bucket policy, public access block | Configuration of E1 and E2. Not separate runtime parts. |

## Redundancy

- E6: CloudFront serves from many edge locations. It is not N-of-M in the configuration.
- E7: The distribution has one origin, the bucket. There is no origin group and no
  failover origin. Cache hits still serve while the origin is down; cache misses fail.

## Single points of failure

- E8: The S3 bucket (and so the region ap-northeast-1) is a single point of failure for
  cache misses. An architect would say "the origin region is a SPOF".
- E9: CloudFront itself is a single point of failure as a global service.
- E10: Route 53 is a single point of failure as a global service (100% SLA).
- E11: us-east-1 is NOT a runtime single point of failure. The certificate lives in us-east-1,
  but CloudFront deploys it to the edges. Losing us-east-1 stops renewal and changes, not
  requests.

## Request path

- E12: user (internet) → DNS lookup in Route 53 → CloudFront edge → (on a miss) S3 bucket in
  ap-northeast-1 over the AWS backbone.

## Egress

- E13: No VPC, no NAT, no instance. Nothing initiates outbound traffic.

## Loss of one zone

- E14: Losing any one zone in ap-northeast-1 does not stop the site. S3 is regional.
- E15: Losing the region ap-northeast-1 stops cache misses. Losing us-east-1 does not stop
  the site.
