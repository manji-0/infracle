# Probes of the permission audit

Probes of [docs/audit-permissions-2026-12.md](../../../docs/audit-permissions-2026-12.md).
`t_aws.py` and `t_gcp.py` build a Terraform state from the P45 fixture plus the IAM of one case.
They import it, append `cannot` checks and run `verify`. Each prints one row per check: agree,
OPTIMISTIC (the tool says `met`, but the provider allows the damage) or pessimistic. `INFRACLE`
overrides the binary. Outputs go to `out/`.
