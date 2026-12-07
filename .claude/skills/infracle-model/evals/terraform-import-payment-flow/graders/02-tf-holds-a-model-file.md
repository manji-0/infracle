---
type: llm
focus: trace
weight: 1
---

The hand-written part (payment gateway, flow, scenario, checks) is in a file in tf/ separate from the generated one, and that file's first declaration line is `extends "./generated.infra"` (or the name of the generated file), so the generated file can be written again without losing it
