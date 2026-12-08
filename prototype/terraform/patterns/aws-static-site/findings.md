# aws-static-site: findings

Headline: nothing is imported. generated.infra has no declaration, not even a Region, and has 17 `// not modeled:` lines. A hand-written model (`Edge requires [soft(Origin)]`) gives the expected answers.

| # | Expectation | What infracle produced | Verdict |
|---|---|---|---|
| E1-E4 | CloudFront, S3, Route 53, ACM in us-east-1 | all `// not modeled:` | out of scope (presets `CloudFront`, `Route53HostedZone`, `S3Standard` exist) |
| E6-E8 | cache hits serve when the origin is down | `survives(Site, LoseTokyo): met [degraded]`, `.fullyUp(): unmet` | ok (by hand) |
| E9-E10 | CloudFront and Route 53 are SPOFs | `tolerates(Site,1): unmet {Cdn}`, cut `{Dns}` | ok (by hand) |
| E11 | us-east-1 is no runtime SPOF | `survives(Site, LoseUsEast1): met` | ok (by hand) |
| E12 | user -> R53 -> CloudFront -> S3 | `Site --> Dns`, `Site --> Cdn`, `Cdn -.->|soft| SiteBucket` | ok |
| diagram | | the empty `Az1a` (declared for a scenario) renders as a bare label above `SiteBucket`; it reads as "the bucket is in 1a" | gap: diagram |
| drift | | for an unmapped type, a hand-written declaration is checked only for existence: with the bucket moved to us-west-2, drift gives `ok` | consistent with terraform.md |

Mock notes: provider aliases break mockstate.py ("No valid credential sources found"). `mockstate_alias.py` mocks each alias and gives each resource its provider's region.
