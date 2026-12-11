#!/usr/bin/env bash
# Make real activity in YOUR sandbox tenant, so the detections have something to find.
# Then wait 15 minutes for the logs to arrive and run scripts/sandbox_backtest.sh.
#
# Safe by construction:
#   - stops unless the tenant you're signed in to equals SANDBOX_TENANT_ID, so it can
#     never touch a work tenant by accident
#   - only creates app registrations named wg-test-agent-*, and never creates a secret
#   - writes the ids it made to .sandbox/ids.env (gitignored), which the backtest and
#     scripts/sandbox_teardown.sh read
#
# What it triggers (and which detection should fire):
#   6 sign-ins with a wrong secret for wg-test-agent-a   -> signin_failures
#   you added as an owner of wg-test-agent-b             -> privilege_change
#   a tag written on the monitor's resource group        -> tampering
# The advanced-hunting and AI-alert detections need extra trials (E5, Defender for AI);
# without them they should return 0 rows, and the backtest records that.
#
# Needs: az login --tenant <sandbox>, and
#   SANDBOX_TENANT_ID   the sandbox tenant id (az account show --query tenantId -o tsv)
#   WORKSPACE_NAME      the Log Analytics workspace name
#   MONITOR_RESOURCE_GROUP (default rg-watchgate-monitor), holding the workspace
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
: "${SANDBOX_TENANT_ID:?set SANDBOX_TENANT_ID to your sandbox tenant id}"
: "${WORKSPACE_NAME:?set WORKSPACE_NAME to the Log Analytics workspace name}"
RG="${MONITOR_RESOURCE_GROUP:-rg-watchgate-monitor}"
PY=.venv/bin/python

tenant=$(az account show --query tenantId -o tsv)
if [ "$tenant" != "$SANDBOX_TENANT_ID" ]; then
  echo "signed in to tenant ${tenant:0:8}..., not the sandbox. Stopping." >&2
  exit 1
fi
sub=$(az account show --query id -o tsv)
me=$(az ad signed-in-user show --query id -o tsv)
ws_id=$(az monitor log-analytics workspace show -g "$RG" -n "$WORKSPACE_NAME" --query customerId -o tsv)
mkdir -p .sandbox

# 1. Three test AI identities: an app registration plus its service principal, no secret.
#    Reuses them if they already exist, so the script can be run again.
make_identity() {   # prints "<appId> <servicePrincipalObjectId>"
  local name="wg-test-agent-$1" app sp
  app=$(az ad app list --display-name "$name" --query "[0].appId" -o tsv)
  [ -n "$app" ] || app=$(az ad app create --display-name "$name" --query appId -o tsv)
  sp=$(az ad sp show --id "$app" --query id -o tsv 2>/dev/null || true)
  [ -n "$sp" ] || sp=$(az ad sp create --id "$app" --query id -o tsv)
  echo "$app $sp"
}
read -r APP_A SP_A < <(make_identity a)
read -r APP_B SP_B < <(make_identity b)
read -r APP_C SP_C < <(make_identity c)
echo "test identities ready: wg-test-agent-a/b/c"

# 2. The Sentinel watchlist 'ai_identities'. Upload ObjectId,Name and name ObjectId as the
#    search key: Sentinel then exposes it as SearchKey itself, and refuses an uploaded
#    column called SearchKey (learned on the first real run).
wl_url="https://management.azure.com/subscriptions/$sub/resourceGroups/$RG/providers/Microsoft.OperationalInsights/workspaces/$WORKSPACE_NAME/providers/Microsoft.SecurityInsights/watchlists/ai_identities?api-version=2023-02-01"
body=$($PY - "$SP_A" "$SP_B" "$SP_C" <<'EOF'
import json, sys
rows = ["ObjectId,Name"] + [f"{i},wg-test-agent-{n}" for i, n in zip(sys.argv[1:], "abc")]
print(json.dumps({"properties": {
    "displayName": "ai_identities", "provider": "watch-gate sandbox", "source": "Local file",
    "itemsSearchKey": "ObjectId", "contentType": "text/csv", "numberOfLinesToSkip": 0,
    "rawContent": "\n".join(rows) + "\n"}}))
EOF
)
az rest --method put --url "$wl_url" --body "$body" -o none && echo "watchlist ai_identities written"

# 3. signin_failures: 6 token requests with a made-up secret (it is not a real credential;
#    each request is refused and shows up as a failed service-principal sign-in).
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -X POST "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" \
    --data-urlencode "client_id=$APP_A" --data-urlencode "client_secret=not-a-real-secret-$RANDOM" \
    --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "scope=https://graph.microsoft.com/.default"
done
echo "6 failed sign-ins sent for wg-test-agent-a"

# 4. privilege_change: add you as an owner of agent b's service principal.
az rest --method post --url "https://graph.microsoft.com/v1.0/servicePrincipals/$SP_B/owners/\$ref" \
  --body "{\"@odata.id\": \"https://graph.microsoft.com/v1.0/directoryObjects/$me\"}" -o none 2>/dev/null \
  && echo "owner added to wg-test-agent-b" || echo "owner already present on wg-test-agent-b (fine on a re-run only)"

# 5. tampering: a write on the monitor's own resource group.
az group update -n "$RG" --tags "wgtest=$(date +%s)" -o none && echo "tag written on $RG"

# Values the backtest renders the queries with. Object ids from a sandbox, not secrets,
# but kept out of git all the same.
b64=$($PY -c 'import base64,json,sys;print(base64.b64encode(json.dumps(sys.argv[1:]).encode()).decode())' "$SP_A" "$SP_B" "$SP_C")
cat > .sandbox/ids.env <<EOF
export SANDBOX_TENANT_ID=$SANDBOX_TENANT_ID
export WORKSPACE_ID=$ws_id
export WORKSPACE_NAME=$WORKSPACE_NAME
export SUBSCRIPTION_ID=$sub
export MONITOR_RESOURCE_GROUP=$RG
export DAILY_CAP_GB=1
export AI_IDENTITIES_B64=$b64
export SENSITIVE_DRIVE_PREFIX=b!AAAAAAAAAAAAAAAAAAAAA
export SENSITIVE_PLACE_LABEL=Payroll
export APPROVED_READER_IDS=$me
export APPROVED_COPILOT_PLUGINS_B64=W10=
export APPROVED_COPILOT_AGENTS_B64=W10=
export APP_A=$APP_A APP_B=$APP_B APP_C=$APP_C
export SP_A=$SP_A SP_B=$SP_B SP_C=$SP_C
export ACTIVITY_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
echo
echo "done. Wait ~15 minutes for the logs to arrive, then:"
echo "  source .sandbox/ids.env && scripts/sandbox_backtest.sh"
