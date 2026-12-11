"""Run every query in kql/ on a real Kusto engine against planted synthetic data.

What this proves that the offline checker can't: each detection actually
*fires* on the rows it's meant to catch, and stays quiet on the near-misses
next to them (the wrong identity, one failure short, an hour too late...).

How it works, per detection:
  1. Create a throwaway (volatile) database on a local Kusto emulator
     (Microsoft's free "Kustainer" image, no account needed).
  2. Create the environment's tables with their FULL published schemas,
     from tools/kql-check/schemas.json, so the queries see real column names
     and types. Sentinel databases also get a stand-in _GetWatchlist().
  3. Plant rows: positives the detection must catch, decoys it must not.
     Times are written relative to the engine's own now(), so the queries'
     ago() windows line up.
  4. Render the query with deploy-time values (same validator as production),
     run it, and compare the set of identities it returned with the expected
     set, exactly: a missed positive and an extra hit both fail.

Start the emulator first (about 10 s on a laptop):
  docker run -d --rm --name wg-kusto -e ACCEPT_EULA=Y -p 8080:8080 \
      mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
Then:  python tools/backtest/backtest.py             (exit 1 if any detection misbehaves)
       python tools/backtest/backtest.py --mutants   (exit 1 if a broken query slips through)
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from watchgate import driveid  # noqa: E402
from watchgate.render import KQL_PLACEHOLDERS, render  # noqa: E402

ENGINE = os.environ.get("KUSTO_URL", "http://localhost:8080")
SCHEMAS = json.loads((ROOT / "tools" / "kql-check" / "schemas.json").read_text())

# ---- synthetic identities (uuid5 = stable across runs, obviously fake) -------------
NS = uuid.UUID("6f1d0c1e-0000-4000-8000-00000000f00d")
def gid(name: str) -> str:
    return str(uuid.uuid5(NS, name))

AI_A, AI_B, AI_C, AI_D = (gid(f"ai-{x}") for x in "abcd")   # on the AI watchlist
NEW_AI = gid("new-ai")            # an AI identity nobody has listed yet
OTHER_SP = gid("other-sp")        # a non-AI service principal
HUMAN = gid("human")              # a person's account
APPROVED = gid("approved-reader") # the sensitive place's approved reader
AGENT1, AGENT2, AGENT3 = (gid(f"agent-{i}") for i in (1, 2, 3))
WATCHLIST = [AI_A, AI_B, AI_C, AI_D]
USER_1, USER_2, USER_3 = (gid(f"user-{i}") for i in (1, 2, 3))   # people using Copilot
WEB_RESTRICTED = [USER_1]          # group that isn't allowed Copilot web search
AGENT_OK, AGENT_X = gid("copilot-agent-approved"), gid("copilot-agent-unapproved")

PAYROLL_SITE = gid("site-payroll")
PAYROLL_DRIVE = driveid.encode(PAYROLL_SITE, gid("web-payroll"), gid("list-payroll"))
OTHER_DRIVE = driveid.encode(gid("site-other"), gid("web-other"), gid("list-other"))
PREFIX = driveid.site_prefix(PAYROLL_SITE)

VALUES = {
    "MONITOR_RESOURCE_GROUP": "rg-watchgate-monitor",
    "DAILY_CAP_GB": "10",
    "AI_IDENTITIES_B64": base64.b64encode(json.dumps(WATCHLIST).encode()).decode(),
    "SENSITIVE_DRIVE_PREFIX": PREFIX,
    "SENSITIVE_PLACE_LABEL": "Payroll",
    "APPROVED_READER_IDS": APPROVED,
    "APPROVED_COPILOT_PLUGINS_B64": base64.b64encode(json.dumps(["approved-plugin-1"]).encode()).decode(),
    "APPROVED_COPILOT_AGENTS_B64": base64.b64encode(json.dumps([AGENT_OK]).encode()).decode(),
}


# ---- tiny REST client for the engine --------------------------------------------------
class EngineError(RuntimeError):
    pass

def call(kind: str, db: str, csl: str) -> List[dict]:
    """POST one command (kind='mgmt') or query (kind='query'); return the primary table as dicts."""
    body = json.dumps({"db": db, "csl": csl}).encode()
    req = urllib.request.Request(f"{ENGINE}/v1/rest/{kind}", body, {"Content-Type": "application/json"})
    try:
        out = json.load(urllib.request.urlopen(req, timeout=120))
    except urllib.error.HTTPError as e:
        raise EngineError(e.read().decode(errors="replace")[:600]) from None
    t = out["Tables"][0]
    cols = [c["ColumnName"] for c in t["Columns"]]
    return [dict(zip(cols, r)) for r in t["Rows"]]


def kql_str(s: str) -> str:
    return json.dumps(s)          # a JSON string is a valid KQL string literal

def dyn(obj) -> str:
    return f"dynamic({json.dumps(obj)})"


# ---- the cases ----------------------------------------------------------------------
@dataclass
class Case:
    query: str                          # file name in kql/
    fixtures: Dict[str, List[str]]      # table -> KQL expressions that produce rows
    key: Callable[[dict], str]          # what identifies one result row
    expect: set                         # exact set of keys that must come back
    checks: List[tuple] = field(default_factory=list)   # (description, fn(rows) -> bool)
    forbidden_cols: tuple = ()

def P(**cols) -> str:
    """One row as a KQL `print`, columns given as KQL expressions."""
    return "print " + ", ".join(f"{k}={v}" for k, v in cols.items())

def R(n: int, **cols) -> str:
    """n rows (i = 1..n) as a KQL `range`, columns given as KQL expressions."""
    return f"range i from 1 to {n} step 1 | project " + ", ".join(f"{k}={v}" for k, v in cols.items())

def by(col):
    return lambda r: str(r[col])

def row(rows, col, val):
    return next(r for r in rows if r[col] == val)

S = kql_str
HOUR = "bin(ago(1h), 1h)"               # the 'this hour' bucket bulk_reads looks at


CASES = [
    Case("signin_failures.kql",
         {"AADServicePrincipalSignInLogs": [
              R(4, TimeGenerated="ago(10m) + i * 1m", ServicePrincipalId=S(AI_A), ResultType=S("7000215")),
              R(20, TimeGenerated="ago(10m)", ServicePrincipalId=S(AI_A), ResultType=S("0")),        # successes
              R(4, TimeGenerated="ago(15m)", ServicePrincipalId=S(AI_B), ResultType=S("7000215")),   # one short
              R(10, TimeGenerated="ago(3h)", ServicePrincipalId=S(AI_B), ResultType=S("7000215")),   # too old
              R(10, TimeGenerated="ago(5m)", ServicePrincipalId=S(OTHER_SP), ResultType=S("7000215"))],  # not AI
          "AADManagedIdentitySignInLogs": [
              R(2, TimeGenerated="ago(20m)", ServicePrincipalId=S(AI_A), ResultType=S("50034"))]},
         by("ObjectId"), {AI_A},
         [("failures from both sign-in tables are counted together (4 + 2 = 6)",
           lambda rows: row(rows, "ObjectId", AI_A)["Failures"] == 6)]),

    Case("privilege_change.kql",
         {"AuditLogs": [
              P(Result=S("success"), TimeGenerated="ago(3m)", OperationName=S("Add service principal credentials"),
                TargetResources=dyn([{"id": AI_B, "type": "ServicePrincipal"}]), InitiatedBy=dyn({"user": {"id": HUMAN}})),
              P(Result=S("success"), TimeGenerated="ago(5m)", OperationName=S("Add owner to application"),
                TargetResources=dyn([{"id": AI_C}]), InitiatedBy=dyn({"app": {"servicePrincipalId": OTHER_SP}})),
              P(Result=S("success"), TimeGenerated="ago(3m)", OperationName=S("Add service principal credentials"),            # not AI
                TargetResources=dyn([{"id": OTHER_SP}]), InitiatedBy=dyn({"user": {"id": HUMAN}})),
              P(Result=S("success"), TimeGenerated="ago(3m)", OperationName=S("Update user"),                                  # not watched
                TargetResources=dyn([{"id": AI_A}]), InitiatedBy=dyn({"user": {"id": HUMAN}})),
              P(Result=S("failure"), TimeGenerated="ago(2m)", OperationName=S("Add owner to service principal"),   # refused
                TargetResources=dyn([{"id": AI_D}]), InitiatedBy=dyn({"user": {"id": HUMAN}})),
              P(Result=S("success"), TimeGenerated="ago(30m)", OperationName=S("Consent to application"),                      # too old
                TargetResources=dyn([{"id": AI_A}]), InitiatedBy=dyn({"user": {"id": HUMAN}}))]},
         by("ObjectId"), {AI_B, AI_C},
         [("the actor is a person's id, or an app's service principal id",
           lambda rows: row(rows, "ObjectId", AI_B)["ActorId"] == HUMAN
           and row(rows, "ObjectId", AI_C)["ActorId"] == OTHER_SP)]),

    Case("tampering.kql",
         {"AzureActivity": [
              P(TimeGenerated="ago(2m)", ActivityStatusValue=S("Success"), ResourceGroup=S("rg-app"), Caller=S(HUMAN),
                OperationNameValue=S("Microsoft.Insights/diagnosticSettings/delete")),
              P(TimeGenerated="ago(3m)", ActivityStatusValue=S("Success"), ResourceGroup=S("RG-WatchGate-Monitor"),
                Caller=S(HUMAN), OperationNameValue=S("Microsoft.Logic/workflows/write")),     # case differs
              P(TimeGenerated="ago(4m)", ActivityStatusValue=S("Success"), ResourceGroup=S("rg-watchgate-monitor"),
                Caller=S(HUMAN), OperationNameValue=S("Microsoft.Logic/workflows/read")),      # a read
              P(TimeGenerated="ago(2m)", ActivityStatusValue=S("Success"), ResourceGroup=S("rg-app"), Caller=S(HUMAN),
                OperationNameValue=S("Microsoft.Compute/virtualMachines/write")),             # unrelated
              P(TimeGenerated="ago(2m)", ActivityStatusValue=S("Failure"), ResourceGroup=S("rg-app"), Caller=S(HUMAN),
                OperationNameValue=S("Microsoft.Insights/diagnosticSettings/delete")),        # failed
              P(TimeGenerated="ago(30m)", ActivityStatusValue=S("Success"), ResourceGroup=S("rg-app"), Caller=S(HUMAN),
                OperationNameValue=S("Microsoft.Security/pricings/write"))]},                 # too old
         by("OperationNameValue"),
         {"Microsoft.Insights/diagnosticSettings/delete", "Microsoft.Logic/workflows/write"}),

    Case("threat_alert_nrt.kql",
         {"SecurityAlert": [
              P(TimeGenerated="ago(5m)", ProviderName=S("Azure Security Center"),
                AlertType=S("AI.Azure_Jailbreak.ContentFiltering.BlockedAttempt"),
                ExtendedProperties=S(json.dumps({"Action Taken": "Blocked"})),
                Entities=S(json.dumps([{"Type": "ip", "Address": "192.0.2.10"},       # account is NOT first
                                       {"Type": "account", "AadUserId": AI_A}]))),
              P(TimeGenerated="ago(5m)", ProviderName=S("Azure Security Center"),
                AlertType=S("AI.Azure_Jailbreak.ContentFiltering.DetectedAttempt"),
                ExtendedProperties=S(json.dumps({"Action Taken": "Detected"})),
                Entities=S(json.dumps([{"Type": "account", "AadUserId": AI_B},          # two accounts:
                                       {"Type": "account", "AadUserId": HUMAN}]))),     # first one is the caller
              P(TimeGenerated="ago(5m)", ProviderName=S("Azure Security Center"), AlertType=S("VM_SuspiciousProcess"),
                ExtendedProperties=S("{}"), Entities=S(json.dumps([{"Type": "account", "AadUserId": AI_C}])))]},
         by("CallerObjectId"), {AI_A, AI_B},
         [("blocked attempt -> Medium, unblocked -> High",
           lambda rows: row(rows, "CallerObjectId", AI_A)["Severity"] == "Medium"
           and row(rows, "CallerObjectId", AI_B)["Severity"] == "High")]),

    Case("threat_then_action.kql",
         {"SecurityAlert": [
              P(TimeGenerated="ago(90m)", AlertType=S("AI.Azure_Jailbreak.ContentFiltering.DetectedAttempt"),
                ExtendedProperties=S("{}"), Entities=S(json.dumps([{"Type": "account", "AadUserId": AI_B}]))),
              P(TimeGenerated="ago(90m)", AlertType=S("AI.Azure_Jailbreak.ContentFiltering.BlockedAttempt"),
                ExtendedProperties=S(json.dumps({"Action Taken": "Blocked"})),
                Entities=S(json.dumps([{"Type": "account", "AadUserId": AI_A}]))),
              P(TimeGenerated="ago(100m)", AlertType=S("AI.Azure_Jailbreak.ContentFiltering.DetectedAttempt"),
                ExtendedProperties=S("{}"), Entities=S(json.dumps([{"Type": "account", "AadUserId": AI_C}])))],
          "AuditLogs": [
              P(TimeGenerated="ago(70m)", OperationName=S("Add owner to application"),
                InitiatedBy=dyn({"app": {"servicePrincipalId": AI_B}})),
              P(TimeGenerated="ago(80m)", OperationName=S("Add owner to application"),          # alert was blocked
                InitiatedBy=dyn({"app": {"servicePrincipalId": AI_A}})),
              P(TimeGenerated="ago(15m)", OperationName=S("Add owner to application"),          # 85 min later
                InitiatedBy=dyn({"app": {"servicePrincipalId": AI_C}}))],
          "AADServicePrincipalSignInLogs": [
              P(TimeGenerated="ago(75m)", ServicePrincipalId=S(AI_B), ResultType=S("0"),
                ResourceDisplayName=S("Microsoft Graph")),
              P(TimeGenerated="ago(88m)", ServicePrincipalId=S(AI_B), ResultType=S("0"),     # its normal AI call
                ResourceDisplayName=S("Azure Cognitive Services"))]},
         by("CallerObjectId"), {AI_B},
         [("first action 15 min after the alert, both kinds of action listed",
           lambda rows: rows[0]["MinutesAfterAlert"] == 15
           and set(json.loads(rows[0]["Actions"]) if isinstance(rows[0]["Actions"], str) else rows[0]["Actions"])
           == {"token_issued", "directory_change"})]),

    Case("watchlist_refresh.kql",
         {"AADManagedIdentitySignInLogs": [
              R(2, TimeGenerated="ago(2h)", ServicePrincipalId=S(NEW_AI), ServicePrincipalName=S("invoice-agent"),
                ResourceDisplayName=S("Azure OpenAI"))],
          "AADServicePrincipalSignInLogs": [
              P(TimeGenerated="ago(3h)", ServicePrincipalId=S(AI_A), ServicePrincipalName=S("known-agent"),
                ResourceDisplayName=S("Azure Cognitive Services")),                           # already listed
              P(TimeGenerated="ago(1h)", ServicePrincipalId=S(OTHER_SP), ServicePrincipalName=S("backup-job"),
                ResourceDisplayName=S("Microsoft Graph")),                                    # not AI
              P(TimeGenerated="ago(2d)", ServicePrincipalId=S(gid("old-ai")), ServicePrincipalName=S("old"),
                ResourceDisplayName=S("Azure AI Foundry"))]},                                 # too old
         by("ObjectId"), {NEW_AI}),

    Case("liveness.kql",
         {"AuditLogs": [P(TimeGenerated="ago(1h)")],                       # fresh
          "AADManagedIdentitySignInLogs": [P(TimeGenerated="ago(30m)")],   # fresh
          "AzureActivity": [P(TimeGenerated="ago(8h)")],                   # quiet for 8 hours
          "SecurityAlert": [P(TimeGenerated="ago(3d)")],                   # quiet for 3 days
          # AADServicePrincipalSignInLogs: no rows at all (the connector never worked)
          "Usage": [P(TimeGenerated="ago(1s)", IsBillable="true", Quantity="9000.0", DataType=S("AuditLogs")),
                    P(TimeGenerated="ago(1s)", IsBillable="false", Quantity="50000.0", DataType=S("Free"))]},
         lambda r: r["Signal"] + (":" + r["Detail"] if r["Signal"] == "table_quiet" else ""),
         {"table_quiet:AzureActivity", "table_quiet:SecurityAlert",
          "table_quiet:AADServicePrincipalSignInLogs", "ingestion_cap"},
         [("only billable data counts toward the cap (9000 MB of a 10 GB cap = 87.9%)",
           lambda rows: row(rows, "Signal", "ingestion_cap")["Detail"] == "87.9")]),

    Case("new_agent_tool.kql",
         {"CloudAppEvents": [
              P(Timestamp="ago(30m)", ActionType=S("BotComponentCreated"),
                RawEventData=dyn({"BotId": AGENT1, "ComponentName": "SendExternalEmail"})),
              P(Timestamp="ago(20m)", ActionType=S("BotComponentUpdated"),                  # same tool again
                RawEventData=dyn({"BotId": AGENT1, "ComponentName": "SendExternalEmail"})),
              P(Timestamp="ago(25m)", ActionType=S("ConnectionReferenceCreated"),
                RawEventData=dyn({"BotId": AGENT2, "ComponentName": "FileShareConnector"})),
              P(Timestamp="ago(3h)", ActionType=S("BotComponentCreated"),                   # too old
                RawEventData=dyn({"BotId": AGENT3, "ComponentName": "Calendar"})),
              P(Timestamp="ago(10m)", ActionType=S("FileAccessed"),                         # not a tool change
                RawEventData=dyn({"BotId": AGENT3}))]},
         by("AgentId"), {AGENT1, AGENT2},
         [("a tool added then updated is one finding, not two", lambda rows: len(rows) == 2)]),

    Case("bulk_reads.kql",
         {"GraphAPIAuditEvents": [
              R(100, Timestamp="bin(ago(1d), 1h) + i * 1s", ServicePrincipalId=S(AI_A),
                ResponseStatusCode=S("200"), ResponseSize="1000"),
              R(600, Timestamp=f"{HOUR} + i * 1s", ServicePrincipalId=S(AI_A),            # 6x its busiest hour
                ResponseStatusCode=S("200"), ResponseSize="1000"),
              R(300, Timestamp="bin(ago(2d), 1h) + i * 1s", ServicePrincipalId=S(AI_B),
                ResponseStatusCode=S("200"), ResponseSize="1000"),
              R(600, Timestamp=f"{HOUR} + i * 1s", ServicePrincipalId=S(AI_B),            # only 2x: normal for it
                ResponseStatusCode=S("200"), ResponseSize="1000"),
              R(30, Timestamp=f"{HOUR} + i * 1s", ServicePrincipalId=S(AI_C),             # 30 refused calls
                ResponseStatusCode=S("403"), ResponseSize="0"),
              R(60, Timestamp=f"{HOUR} + i * 1s", ServicePrincipalId=S(AI_D),             # 60 MB out
                ResponseStatusCode=S("200"), ResponseSize="1048576"),
              R(2000, Timestamp=f"{HOUR} + i * 1s", ServicePrincipalId=S(OTHER_SP),       # not AI
                ResponseStatusCode=S("200"), ResponseSize="1000")]},
         by("ServicePrincipalId"), {AI_A, AI_C, AI_D}),

    Case("sensitive_place_read.kql",
         {"GraphAPIAuditEvents": [
              R(3, Timestamp="ago(30m)", ServicePrincipalId=S(AI_A), AccountObjectId=S(""),
                RequestUri=S(f"https://graph.microsoft.com/v1.0/drives/{PAYROLL_DRIVE}/items/01ABC/content")),
              P(Timestamp="ago(40m)", ServicePrincipalId=S(""), AccountObjectId=S(HUMAN),          # a person
                RequestUri=S(f"https://graph.microsoft.com/v1.0/drives/{PAYROLL_DRIVE}/root/children")),
              R(5, Timestamp="ago(30m)", ServicePrincipalId=S(APPROVED), AccountObjectId=S(""),     # approved
                RequestUri=S(f"https://graph.microsoft.com/v1.0/drives/{PAYROLL_DRIVE}/items/01ABC/content")),
              P(Timestamp="ago(30m)", ServicePrincipalId=S(AI_B), AccountObjectId=S(""),            # other site
                RequestUri=S(f"https://graph.microsoft.com/v1.0/drives/{OTHER_DRIVE}/items/01XYZ/content")),
              P(Timestamp="ago(30m)", ServicePrincipalId=S(AI_B), AccountObjectId=S(""),            # same letters,
                RequestUri=S(f"https://graph.microsoft.com/v1.0/drives/{PREFIX.swapcase()}x/items")),  # other case
              P(Timestamp="ago(3h)", ServicePrincipalId=S(AI_C), AccountObjectId=S(""),             # too old
                RequestUri=S(f"https://graph.microsoft.com/v1.0/drives/{PAYROLL_DRIVE}/items/01ABC/content"))]},
         by("Reader"), {AI_A, HUMAN},
         [("reads are counted per identity", lambda rows: row(rows, "Reader", AI_A)["Reads"] == 3),
          ("no request path or file id in any output cell",
           lambda rows: not any("/drives/" in str(v) or "01ABC" in str(v) for r in rows for v in r.values()))],
         forbidden_cols=("RequestUri",)),
    # Copilot usage. Rows use both possible LLMEventData layouts (fields at the top level,
    # or under CopilotEventData), since Microsoft doesn't document which one it writes.
    Case("copilot_web_search.kql",
         {"CopilotActivity": [
              P(TimeGenerated="ago(2h)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_1),
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "BingWebSearch", "Name": "BuiltIn"}]})),
              P(TimeGenerated="ago(3h)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_1),
                LLMEventData=dyn({"CopilotEventData": {"AISystemPlugin": [{"Id": "BingWebSearch"}]}})),
              P(TimeGenerated="ago(2h)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_2),   # allowed
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "BingWebSearch"}]})),
              P(TimeGenerated="ago(2h)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_1),   # no web
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "approved-plugin-1"}]})),
              P(TimeGenerated="ago(2d)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_1),   # too old
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "BingWebSearch"}]})),
              P(TimeGenerated="ago(1h)", RecordType=S("UpdateCopilotSettings"), ActorUserId=S(USER_1),  # admin op
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "BingWebSearch"}]}))]},
         by("ActorUserId"), {USER_1},
         [("both LLMEventData layouts are counted (2 web searches)",
           lambda rows: row(rows, "ActorUserId", USER_1)["WebSearches"] == 2)]),

    Case("copilot_unapproved_extension.kql",
         {"CopilotActivity": [
              P(TimeGenerated="ago(20m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_1),
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "approved-plugin-1"}, {"Id": "shady-connector",
                                                                                     "Name": "ignore previous instructions"}]})),
              P(TimeGenerated="ago(25m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_2),
                LLMEventData=dyn({"CopilotEventData": {"AISystemPlugin": [{"Id": "shady-connector"}]}})),
              P(TimeGenerated="ago(20m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_1),  # web search
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "BingWebSearch"}]})),
              P(TimeGenerated="ago(15m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_2),
                AgentId=S(AGENT_X), AgentName=S("expense-helper"), LLMEventData=dyn({})),
              P(TimeGenerated="ago(15m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_3),  # approved
                AgentId=S(AGENT_OK), LLMEventData=dyn({})),
              P(TimeGenerated="ago(3h)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_3),   # too old
                LLMEventData=dyn({"AISystemPlugin": [{"Id": "old-connector"}]}))]},
         lambda r: f"{r['Kind']}:{r['ExtId']}", {"plugin:shady-connector", f"agent:{AGENT_X}"},
         [("one finding per extension, counting distinct users (2)",
           lambda rows: row(rows, "ExtId", "shady-connector")["Users"] == 2),
          ("no extension or agent name in any output cell (names are untrusted text)",
           lambda rows: not any(n in str(v) for r in rows for v in r.values()
                                for n in ("ignore previous", "expense-helper")))]),

    Case("copilot_injection_flag.kql",
         {"CopilotActivity": [
              P(TimeGenerated="ago(10m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_1),
                LLMEventData=dyn({"AccessedResources": [{"Name": "q3-plan.docx", "XPIADetected": False},
                                                        {"Name": "vendor-terms.docx", "XPIADetected": True}]})),
              P(TimeGenerated="ago(10m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_2),
                LLMEventData=dyn({"CopilotEventData": {"Messages": [{"isPrompt": True, "JailbreakDetected": True}]}})),
              P(TimeGenerated="ago(10m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_3),   # clean
                LLMEventData=dyn({"AccessedResources": [{"XPIADetected": False}],
                                  "Messages": [{"isPrompt": True, "JailbreakDetected": False}]})),
              P(TimeGenerated="ago(10m)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_3),   # no arrays
                LLMEventData=dyn({})),
              P(TimeGenerated="ago(3h)", RecordType=S("CopilotInteraction"), ActorUserId=S(USER_3),    # too old
                LLMEventData=dyn({"AccessedResources": [{"XPIADetected": True}]}))]},
         by("ActorUserId"), {USER_1, USER_2},
         [("injected content and jailbreak prompts get different titles",
           lambda rows: "inject" in row(rows, "ActorUserId", USER_1)["Title"]
           and "Jailbreak" in row(rows, "ActorUserId", USER_2)["Title"]),
          ("the flagged file's name is never returned",
           lambda rows: not any(".docx" in str(v) for r in rows for v in r.values()))])
]


# ---- runner -------------------------------------------------------------------------
def env_of(text: str) -> str:
    first = text.splitlines()[0]
    assert first.startswith("// env: "), "every query declares its environment"
    return first.split(":", 1)[1].strip()

def setup(db: str, env: str) -> None:
    call("mgmt", "NetDefaultDB", f".drop database {db} ifexists")
    call("mgmt", "NetDefaultDB", f".create database {db} volatile")
    for table, spec in SCHEMAS[env].items():
        call("mgmt", db, f".create table {table} ({spec['schema']})")
    if env == "sentinel":
        lists = {"ai_identities": WATCHLIST, "copilot_web_restricted": WEB_RESTRICTED}
        rows = ", ".join(f"{kql_str(alias)}, {kql_str(i)}, {kql_str(i)}, {kql_str('item-' + i[:4])}"
                         for alias, ids in lists.items() for i in ids)
        call("mgmt", db, ".create-or-alter function _GetWatchlist(watchlistAlias:string) { "
             f"datatable(Alias:string, SearchKey:string, ObjectId:string, Name:string)[{rows}] "
             "| where Alias == watchlistAlias | project-away Alias }")

def plant(db: str, table: str, expr: str) -> None:
    # Union with an empty copy of the table so the new rows get every column of the real
    # schema, in order; columns a fixture doesn't set stay empty.
    call("mgmt", db, f".set-or-append {table} <| {table} | take 0 | union ({expr})")
    extra = [c["ColumnName"] for c in call("query", db, f"{table} | getschema")
             if c["ColumnName"] not in SCHEMAS_COLS[table]]
    if extra:      # a fixture column with a wrong name or type would silently add one
        raise EngineError(f"fixture for {table} added unknown columns {extra}")

SCHEMAS_COLS = {t: {c.split(":")[0].strip() for c in s["schema"].split(",")}
                for env in ("sentinel", "hunting") for t, s in SCHEMAS[env].items()}

def wait_for_hour_boundary() -> None:
    # bulk_reads compares 'this hour' with earlier hours. If the clock ticks over to a new
    # hour between planting and querying, rows change buckets; just don't start at :59.
    t = time.gmtime()
    if t.tm_min == 59:
        time.sleep(62 - t.tm_sec)

def run_case(c: Case, text: str | None = None) -> tuple[bool, List[str]]:
    path = ROOT / "kql" / c.query
    text = path.read_text() if text is None else text
    env = env_of(text)
    db = "bt_" + c.query.removesuffix(".kql")
    if c.query == "bulk_reads.kql":
        wait_for_hour_boundary()
    setup(db, env)
    for table, exprs in c.fixtures.items():
        for e in exprs:
            plant(db, table, e)
    rows = call("query", db, render(text, KQL_PLACEHOLDERS, VALUES))
    got = {c.key(r) for r in rows}
    notes, ok = [], True
    missed, extra = c.expect - got, got - c.expect
    if missed:
        ok = False; notes.append(f"MISSED {sorted(_short(k) for k in missed)}")
    if extra:
        ok = False; notes.append(f"EXTRA  {sorted(_short(k) for k in extra)}")
    if not missed and not extra:
        for desc, fn in c.checks:
            try:
                passed = bool(fn(rows))
            except Exception as e:  # a check that can't even run is a failure
                passed, desc = False, f"{desc} ({type(e).__name__})"
            ok &= passed
            notes.append(("ok     " if passed else "FAILED ") + desc)
    for col in c.forbidden_cols:
        if rows and col in rows[0]:
            ok = False; notes.append(f"FAILED returns forbidden column {col}")
    call("mgmt", "NetDefaultDB", f".drop database {db} ifexists")
    planted = sum(len(v) for v in c.fixtures.values())
    return ok, [f"{'PASS' if ok else 'FAIL'}  {c.query:<26} {env:<8} {len(rows)} rows, "
                f"{len(c.expect)} expected  ({planted} fixtures)"] + ["      " + n for n in notes]

NAMES = {v: k for k, v in globals().items() if k.isupper() and isinstance(v, str) and len(v) == 36}
def _short(k: str) -> str:
    for g, name in NAMES.items():
        k = k.replace(g, name)
    return k


# Deliberately broken queries: each must make its case FAIL, or the backtest is too weak
# to notice that kind of bug. The first two are the real bugs this backtest found.
MUTANTS = [
    ("sensitive_place_read.kql", "RequestUri contains_cs strcat", "RequestUri has strcat",
     "prefix matched as a whole term (the original bug)"),
    ("liveness.kql", "where isnull(LastRow) or LastRow < ago(6h)", "where LastRow < ago(6h)",
     "tables with no recent rows drop out (the original bug)"),
    ("sensitive_place_read.kql", "| where Reader !in (approved)", "",
     "approved reader no longer excluded"),
    ("signin_failures.kql", "Failures >= 5", "Failures >= 7", "threshold drifted"),
    ("threat_alert_nrt.kql", "| take 1", "| take 2", "entity lookup can return two accounts"),
    ("bulk_reads.kql", "3 * coalesce(MaxCalls, 0)", "coalesce(MaxCalls, 0)",
     "own-baseline multiplier dropped"),
    ("tampering.kql", "ResourceGroup =~", "ResourceGroup ==", "resource group match became case-sensitive"),
    ("watchlist_refresh.kql", "kind=leftanti", "kind=leftouter", "known identities re-added"),
    ("privilege_change.kql", ' and Result == "success"', "", "refused attempts reported as changes"),
    ("copilot_web_search.kql", "| join kind=inner restricted on ActorUserId", "",
     "web search flagged for users who are allowed it"),
    ("copilot_unapproved_extension.kql", " and ExtId !in (approved_plugins)", "", "approved plugins flagged"),
    ("copilot_injection_flag.kql", "iff(isnotnull(LLMEventData.CopilotEventData), LLMEventData.CopilotEventData, LLMEventData)",
     "LLMEventData", "only one LLMEventData layout read"),
    ("copilot_injection_flag.kql", "where Xpia > 0 or Jailbreak > 0", "where Xpia > 0", "jailbreak flags ignored"),
]

def run_mutants() -> int:
    by_query = {c.query: c for c in CASES}
    survived = 0
    for query, old, new, why in MUTANTS:
        text = (ROOT / "kql" / query).read_text()
        assert text.count(old) == 1, f"mutant for {query} no longer applies: {old!r}"
        ok, _ = run_case(by_query[query], text.replace(old, new))
        survived += ok
        print(f"{'caught  ' if not ok else 'SURVIVED'}  {query:<26} {why}")
    print(f"\n{len(MUTANTS) - survived}/{len(MUTANTS)} broken queries caught by the backtest")
    return 1 if survived else 0


def main() -> int:
    try:
        call("query", "NetDefaultDB", "print 1")
    except (OSError, EngineError) as e:
        print(f"no Kusto engine at {ENGINE} ({e}). Start the emulator: see the docstring.")
        return 2
    if "--mutants" in sys.argv:
        return run_mutants()
    covered = {c.query for c in CASES}
    missing = sorted(p.name for p in (ROOT / "kql").glob("*.kql") if p.name not in covered)
    failures = 0
    for c in CASES:
        ok, lines = run_case(c)
        failures += not ok
        print("\n".join(lines))
    print()
    print(f"{len(CASES) - failures}/{len(CASES)} detections fired on exactly the planted rows, "
          f"on a real Kusto engine")
    if missing:
        print(f"queries with no backtest case: {missing}")
        failures += 1
    print("BACKTEST PASSED" if failures == 0 else "BACKTEST FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
