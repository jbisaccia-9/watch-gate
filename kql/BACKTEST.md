# KQL backtest

Generated 2026-12-11 by `scripts/sandbox_backtest.sh` against a sandbox workspace,
lookback 3h. Row counts only: no query output is recorded here.

Expected: the three detections scripts/sandbox_activity.sh triggers should fire;
the rest need trials the sandbox may not have, so 0 rows (or an error) is fine there.

| query | env | expected | result |
|---|---|---|---|
| bulk_reads.kql | hunting | no activity planted | not available: no Defender XDR advanced hunting in this tenant |
| liveness.kql | sentinel | flags the tables with no data | ok, 2 rows |
| new_agent_tool.kql | hunting | no activity planted | not available: no Defender XDR advanced hunting in this tenant |
| privilege_change.kql | sentinel | fires (>= 1 row) | ok, 1 rows |
| sensitive_place_read.kql | hunting | no activity planted | not available: no Defender XDR advanced hunting in this tenant |
| signin_failures.kql | sentinel | fires (>= 1 row) | ok, 1 rows |
| tampering.kql | sentinel | fires (>= 1 row) | ok, 1 rows |
| threat_alert_nrt.kql | sentinel | no activity planted | ok, 0 rows |
| threat_then_action.kql | sentinel | no activity planted | ok, 0 rows |
| watchlist_refresh.kql | sentinel | no activity planted | ok, 0 rows |

Notes from this run (personal-account sandbox: Sentinel + Log Analytics free tier,
no Entra P1/P2, no Defender XDR):
- liveness: 2 rows = the two monitored tables that never received data in this tenant
  (managed-identity sign-ins, security alerts). Before the fix in this repo it would have
  reported neither.
- The three advanced-hunting queries need a Defender XDR license; they are covered by
  the emulator backtest only.
- Three bugs only real data could show were found and fixed on this run: see the README,
  "How the KQL is checked".
