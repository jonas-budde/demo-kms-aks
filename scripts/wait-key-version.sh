#!/usr/bin/env bash
# Polls the Key Vault audit log until KeyEncrypt/KeyDecrypt use the given key version.
# Usage: scripts/wait-key-version.sh <workspace-customer-id> <version> [max-minutes]
set -u
ws="$1"; version="$2"; max="${3:-120}"
end=$(( $(date +%s) + max * 60 ))
while [ "$(date +%s)" -lt "$end" ]; do
  n=$(az monitor log-analytics query -w "$ws" -o tsv --analytics-query \
    "AzureDiagnostics | where OperationName in ('KeyEncrypt','KeyDecrypt') and id_s endswith '$version' | summarize min(TimeGenerated)" 2>/dev/null | tail -1 | awk '{print $NF}')
  echo "$(date -u +%H:%M:%S) first use of $version: ${n:-none}"
  [ -n "${n:-}" ] && [ "$n" != "None" ] && exit 0
  sleep 300
done
echo "timeout"; exit 1
