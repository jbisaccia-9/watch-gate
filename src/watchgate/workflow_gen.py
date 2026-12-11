"""Generate the scheduled-check workflow definitions from the KQL files.

The workflow JSON is GENERATED, never hand-edited: a test regenerates it and
fails if the committed file drifted from this generator or from its KQL.

Each generated workflow encodes three lessons:
- the recurrence trigger ships DISABLED (recurrence triggers fire on deploy;
  enable only after roles are granted),
- every action that carries query results has secure inputs/outputs, so run
  history does not show names or rows,
- a failed query or failed incident write ends the run as Failed ("fail
  loud"), which trips the failed-run metric alert.

The shape follows a Logic Apps (Consumption) definition, trimmed to the parts
that matter for review.
"""
from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
KQL_DIR = ROOT / "kql"
OUT_DIR = ROOT / "workflows"

# check name -> (kql file, recurrence, level)
CHECKS = {
    "check-new-agent-tools": ("new_agent_tool.kql", {"frequency": "Hour", "interval": 1}, "HIGH"),
    "check-bulk-reads": ("bulk_reads.kql", {"frequency": "Hour", "interval": 1}, "HIGH"),
    "check-sensitive-place-reads": ("sensitive_place_read.kql", {"frequency": "Hour", "interval": 1}, "CRITICAL"),
    "check-watchlist-refresh": ("watchlist_refresh.kql", {"frequency": "Day", "interval": 1}, "LOW"),
}

_SECURE = {"secureData": {"properties": ["inputs", "outputs"]}}


def build(name: str) -> dict:
    kql_file, recurrence, level = CHECKS[name]
    query = (KQL_DIR / kql_file).read_text()
    return {
        "definition": {
            "$schema": "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#",
            "contentVersion": "1.0.0.0",
            "triggers": {"Recurrence": {"type": "Recurrence", "recurrence": recurrence}},
            "actions": {
                "Run_query": {
                    "type": "Http", "runtimeConfiguration": _SECURE,
                    "inputs": {"method": "POST", "uri": "@{parameters('queryEndpoint')}",
                               "authentication": {"type": "ManagedServiceIdentity"},
                               "body": {"Query": query}},
                },
                "Fail_if_query_failed": {
                    "type": "Terminate", "runAfter": {"Run_query": ["Failed", "TimedOut"]},
                    "inputs": {"runStatus": "Failed",
                               "runError": {"code": "QueryFailed", "message": "check could not read its input"}},
                },
                "For_each_finding": {
                    "type": "Foreach", "runAfter": {"Run_query": ["Succeeded"]},
                    "foreach": "@body('Run_query')?['tables']?[0]?['rows']",
                    "runtimeConfiguration": {"concurrency": {"repetitions": 1}},
                    "actions": {
                        "Get_incident": {"type": "Http", "runtimeConfiguration": _SECURE,
                                         "inputs": {"method": "GET", "uri": "@{parameters('incidentsUri')}/@{items()[0]}",
                                                    "authentication": {"type": "ManagedServiceIdentity"}}},
                        "Create_if_404": {"type": "Http", "runtimeConfiguration": _SECURE,
                                          "runAfter": {"Get_incident": ["Failed"]},
                                          "inputs": {"method": "PUT", "uri": "@{parameters('incidentsUri')}/@{items()[0]}",
                                                     "authentication": {"type": "ManagedServiceIdentity"},
                                                     "body": {"properties": {"level": level, "title": "@{items()[1]}"}}}},
                        "Fail_if_create_failed": {"type": "Terminate",
                                                  "runAfter": {"Create_if_404": ["Failed", "TimedOut"]},
                                                  "inputs": {"runStatus": "Failed",
                                                             "runError": {"code": "IncidentWriteFailed",
                                                                          "message": "check could not raise its incident"}}},
                    },
                },
            },
            "parameters": {"queryEndpoint": {"type": "String"}, "incidentsUri": {"type": "String"}},
        },
        "state": "Disabled",
    }


def render_all() -> dict[str, str]:
    return {f"{n}.json": json.dumps(build(n), indent=2, sort_keys=True) + "\n" for n in CHECKS}


def write_all() -> list[str]:
    OUT_DIR.mkdir(exist_ok=True)
    for fname, text in render_all().items():
        (OUT_DIR / fname).write_text(text)
    return sorted(render_all())


def drift() -> list[str]:
    """Names of committed workflow files that differ from a fresh generation."""
    return [f for f, text in render_all().items()
            if not (OUT_DIR / f).exists() or (OUT_DIR / f).read_text() != text]
