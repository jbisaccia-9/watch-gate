# KQL detections

The deployable versions of the rules in `src/watchgate/detections.py`.
Python versions are unit-tested offline; these are what a real workspace runs.

- Written fresh for a personal sandbox. Table and column names follow the
  public schemas at the time of writing: **verify them in your own tenant.**
- `{{PLACEHOLDERS}}` are deploy-time values, filled in by `watchgate.render`
  after validation. Nothing tenant-specific is committed.
- `_GetWatchlist('ai_identities')` is the AI-identity watchlist (SIEM side).
  Advanced-hunting queries can't see it, so the scheduled checks receive it as
  a base64 parameter instead (`{{AI_IDENTITIES_B64}}`), which no row text can
  alter.
- Backtest every query against 7 to 30 days of history before enabling it,
  and record the result in the PR.

| file | runs as | level |
|---|---|---|
| signin_failures.kql | scheduled rule, 5 min | HIGH |
| privilege_change.kql | scheduled rule, 5 min | HIGH |
| threat_alert_nrt.kql | near-real-time rule | MEDIUM / HIGH |
| threat_then_action.kql | near-real-time rule | CRITICAL |
| tampering.kql | scheduled rule, 5 min | HIGH |
| liveness.kql | scheduled rule, 1 h | LOW / HIGH |
| new_agent_tool.kql | scheduled check (advanced hunting), 1 h | HIGH |
| bulk_reads.kql | scheduled check (advanced hunting), 1 h | HIGH |
| sensitive_place_read.kql | scheduled check (advanced hunting), 1 h | CRITICAL |
| watchlist_refresh.kql | scheduled check, daily (add-only) | LOW |
