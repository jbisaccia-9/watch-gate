#!/usr/bin/env bash
# Run every KQL detection against a REAL sandbox and record what came back.
#
# The offline checker (tools/kql-check) proves each query parses and every
# table/column exists in Microsoft's published schemas. It cannot prove the
# query finds anything. This script does that half, against YOUR sandbox:
#   - "sentinel" queries go to a Log Analytics workspace (az monitor log-analytics query)
#   - "hunting" queries go to Defender XDR advanced hunting (Graph runHuntingQuery via az rest)
# Results (row counts, errors) are written to kql/BACKTEST.md. Commit that file.
#
# Use a personal sandbox tenant only. Never point this at an employer tenant.
#
# Needs:  az login (to the sandbox tenant), plus
#   WORKSPACE_ID    Log Analytics workspace (customer) id of the sandbox
#   LOOKBACK        e.g. 7d or 30d (default 7d) - prepended as a time filter note only
# Deploy-time placeholders are filled by watchgate.render from these env vars:
#   MONITOR_RESOURCE_GROUP, DAILY_CAP_GB, AI_IDENTITIES_B64,
#   SENSITIVE_DRIVE_PREFIX, SENSITIVE_PLACE_LABEL, APPROVED_READER_IDS
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
: "${WORKSPACE_ID:?set WORKSPACE_ID to the sandbox workspace id}"
LOOKBACK="${LOOKBACK:-7d}"
PY=.venv/bin/python
OUT=kql/BACKTEST.md
tenant=$(az account show --query tenantId -o tsv)

{
  echo "# KQL backtest"
  echo
  echo "Generated $(date -u +%Y-%m-%d) by \`scripts/sandbox_backtest.sh\` against a sandbox workspace,"
  echo "lookback ${LOOKBACK}. Row counts only: no query output is recorded here."
  echo
  echo "| query | env | result |"
  echo "|---|---|---|"
} > "$OUT"

for f in kql/*.kql; do
  env=$(head -1 "$f" | sed -E 's#^//[[:space:]]*env:[[:space:]]*##')
  # Render placeholders with validated values (fails closed on a bad value).
  q=$($PY -m watchgate render-file "$f")
  if [ "$env" = "sentinel" ]; then
    if res=$(az monitor log-analytics query -w "$WORKSPACE_ID" --analytics-query "$q" --timespan "P$(printf %s "$LOOKBACK" | tr a-z A-Z)" -o json 2>&1); then
      n=$(printf '%s' "$res" | $PY -c 'import json,sys;print(len(json.load(sys.stdin)))')
      r="ok, ${n} rows"
    else r="ERROR: $(printf '%s' "$res" | head -1 | cut -c1-120)"; fi
  else
    body=$($PY -c 'import json,sys;print(json.dumps({"Query":sys.stdin.read()}))' <<<"$q")
    if res=$(az rest --method post --url https://graph.microsoft.com/v1.0/security/runHuntingQuery --body "$body" 2>&1); then
      n=$(printf '%s' "$res" | $PY -c 'import json,sys;print(len(json.load(sys.stdin).get("results",[])))')
      r="ok, ${n} rows"
    else r="ERROR: $(printf '%s' "$res" | head -1 | cut -c1-120)"; fi
  fi
  echo "| $(basename "$f") | $env | $r |" >> "$OUT"
  echo "$(basename "$f"): $r"
done
echo "wrote $OUT (tenant ${tenant:0:8}...)"
