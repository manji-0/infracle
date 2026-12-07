# Expected model: cloudflare-front-aws

Written before running infracle.

## Components and placement

| Component | Where | Notes |
|---|---|---|
| Cloudflare zone `shop.example` | global (Cloudflare edge) | proxies www, admin, apex |
| Cloudflare LB `www` | global | pools tokyo then osaka (failover order, `steering_policy = off`), fallback osaka; both monitored, min 1 origin |
| Pool `web-tokyo` | origin: Tokyo ALB | |
| Pool `web-osaka` | origin: Osaka ALB | |
| ALB `shop-tokyo-alb` | ap-northeast-1, public subnets in 1a and 1c | internet-facing |
| ALB `shop-osaka-alb` | ap-northeast-3, public subnets in 3a and 3b | internet-facing |
| EC2 `app` x2 per region | Tokyo: 1a, 1c. Osaka: 3a, 3b. Private subnets | target group needs 1 of 2 |
| VPC, IGW per region | region | |

## Redundancy

- www: Cloudflare LB fails over Tokyo -> Osaka. www survives the loss of a whole AWS region.
- Inside a region: the ALB spans 2 AZs; the target group has 1 instance per AZ (1 of 2).
- admin: Tokyo only (proxied CNAME to the Tokyo ALB). It does not survive the loss of ap-northeast-1.
- apex: CNAME to www inside the zone (CNAME flattening); it should behave like www, but the
  model may not follow a CNAME to another record of the zone. Guess: mapped as an external origin.

## Single points of failure

- The Cloudflare zone (edge) for every hostname.
- For admin: the Tokyo ALB and region ap-northeast-1.
- For www: none other than the zone (each region is redundant with the other).

## Request paths

1. User -> Cloudflare edge -> LB www -> Tokyo ALB (or Osaka ALB) -> an EC2 target in that region.
2. User -> Cloudflare edge -> admin -> Tokyo ALB -> EC2 in Tokyo.
3. The ALB to EC2 hop is inside the VPC (public subnet -> private subnet).

## Egress

- None: private subnets have no NAT. EC2 cannot reach the Internet. A flow EC2 -> Internet should
  be Unreachable.

## What should survive

- Loss of one AZ (ap-northeast-1a): www and admin up (1c target remains).
- Loss of region ap-northeast-1: www up via Osaka; admin down.
- Loss of ap-northeast-3: www up via Tokyo; admin up.

## What a faithful diagram should show

- Architecture: Internet -> Cloudflare zone -> (www) both ALBs, each in its region box -> EC2s
  in zone boxes; (admin) Tokyo ALB only. The zone is the strong SPOF. The Tokyo ALB/region is a SPOF
  of admin only, not of www.
- Placement: two AWS region boxes with two zones each; Cloudflare items outside any box.
- Network: two VPCs side by side; ALB attached to both public subnets; Internet routes to public
  subnets via the IGW.
