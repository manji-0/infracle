---
tags: [skill-creator]
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

うちの EC2 構成、SLO 99.95% (30日) を満たせてるか infracle で見てほしい。東京リージョンで、ALB の後ろに EC2 が 2 台 (1a と 1c に 1 台ずつ、どっちか 1 台生きてれば OK)、DB は RDS Multi-AZ (primary 1a、standby 1c、フェイルオーバー 1〜2 分)。数字は EC2 が MTBF 720h / MTTR 30m、RDS が MTBF 2000h / MTTR 1h くらい、ゾーンは年 1 回 4 時間くらい落ちる想定。ALB は SLA 99.99%。モデルは scratch/shop.infra に置いて。
