#!/usr/bin/env bash
# Remove what scripts/sandbox_activity.sh created: the three wg-test-agent-* app
# registrations (deleting an app also deletes its service principal), the watchlist and
# the test tag. It does NOT delete the resource group, the workspace or your trials:
# delete the resource group and cancel the trials yourself when you're done.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
# shellcheck disable=SC1091
source .sandbox/ids.env
tenant=$(az account show --query tenantId -o tsv)
if [ "$tenant" != "$SANDBOX_TENANT_ID" ]; then
  echo "signed in to tenant ${tenant:0:8}..., not the sandbox. Stopping." >&2
  exit 1
fi
for app in "$APP_A" "$APP_B" "$APP_C"; do
  az ad app delete --id "$app" && echo "deleted app ${app:0:8}..."
done
az rest --method delete -o none --url "https://management.azure.com/subscriptions/$SUBSCRIPTION_ID/resourceGroups/$MONITOR_RESOURCE_GROUP/providers/Microsoft.OperationalInsights/workspaces/$WORKSPACE_NAME/providers/Microsoft.SecurityInsights/watchlists/ai_identities?api-version=2023-02-01" \
  && echo "deleted watchlist ai_identities"
az group update -n "$MONITOR_RESOURCE_GROUP" --remove tags.wgtest -o none && echo "removed test tag"
echo "Deleted apps sit in Entra's recycle bin for 30 days; that's fine for a sandbox."
