# aws-tgw-isolated-egress: expectations (P41)

Written before the import supports TGW route tables. Two spokes and an egress VPC on one Transit Gateway with default association and propagation off. The spokes table sends `0.0.0.0/0` to the egress attachment and blackholes `10.0.0.0/8`; the egress table holds the spokes' propagated CIDRs.

- Each spoke reaches the internet through the egress VPC's NAT gateway in its own zone.
- Spoke to spoke is unreachable: the blackhole, not the default route, decides it.
- The egress public subnets reach each spoke back through the egress table.

The paths, cut sets and verdicts are in [`../p41-checks/isolated.expected`](../p41-checks/isolated.expected).
