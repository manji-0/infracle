---
tags: [skill-creator]
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

prototype/terraform/shop.tfstate.json から infracle のモデルを作って、ap-northeast-1a が全断したとき app (1a) から外部の決済ゲートウェイへの通信が生きるか確認して。決済ゲートウェイはインターネットの向こうにある外部サービス。作ったものは scratch/tf/ に置いて。
