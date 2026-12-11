#!/usr/bin/env bash
# Polls the API server and reads a secret every 2 seconds, logs failures and latency.
# Usage: KUBECONFIG=../kubeconfig scripts/probe.sh results/probe-pmk.log
set -u
out="${1:-/dev/stdout}"
while true; do
  s=$(date +%s)
  if kubectl -n kms-demo get secret demo-secret -o name >/dev/null 2>&1; then r=ok; else r=FAIL; fi
  e=$(date +%s)
  echo "$(date -u +%H:%M:%S) $r $((e - s))s" >> "$out"
  sleep 2
done
