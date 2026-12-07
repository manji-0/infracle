---
tags: [skill-creator]
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

scratch/shop.infra のモデル (無ければ ALB + EC2 2台(1a/1c) + RDS Multi-AZ の構成で作って) に、セッション用の ElastiCache Redis を 1 台 (1a) 足したい。web は Redis がないと動かない。これでどこが単一障害点になるか教えて。あと直す案 (Redis をレプリカ付きにする、または Redis 依存を soft にする) を比べて、どっちが SLO 99.95% に効くか数字で見せて。
