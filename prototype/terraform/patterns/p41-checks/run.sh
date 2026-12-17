#!/bin/sh
# P41 checks: import both TGW states with the binary under test, then print what the
# .expected files state. Usage: run.sh [path/to/infracle]
set -u
B=${1:-../../../../target/release/infracle}
cd "$(dirname "$0")"
$B import terraform ../aws-tgw-hub-spoke/state.json > hub-spoke.generated.infra || exit 1
$B import terraform ../aws-tgw-isolated-egress/state.json > isolated.generated.infra || exit 1
for m in hub-spoke isolated; do
  echo "=== $m"
  $B paths $m.probe.infra
  $B verify $m.probe.infra | sed -n '/^service Out1A/,/^  importance/p' | grep '^    {'
  $B verify $m.probe.infra | grep '^survives'
done
echo "=== isolated-blackhole"
$B paths isolated-blackhole.probe.infra 2>&1 | grep -i unreachable
