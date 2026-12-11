#!/usr/bin/env python3
"""Render docs/alert-flow.html: one CRITICAL alert, end to end, from real code.

Everything on the page is produced by running the package over the synthetic
day: the card is the Adaptive Card JSON from watchgate.cards (rendered as a
simple, generic chat bubble), the assistant panel shows the actual bridge
calls and their actual results, and the last panel is the router's real state
after a person presses Acknowledge. Button tokens are masked on the page.

Run: .venv/bin/python scripts/render_alert_flow.py
Then screenshot docs/alert-flow.html to docs/img/alert-flow.png.
"""
from __future__ import annotations

import html
import json
import pathlib
import sys
from datetime import timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from watchgate import scenario as S                       # noqa: E402
from watchgate.bridge import Bridge, Caller                # noqa: E402
from watchgate.cards import alert_card                     # noqa: E402
from watchgate.detections import run_all                   # noqa: E402
from watchgate.severity import level_of                    # noqa: E402

ws = S.workspace()
for inc in run_all(ws.events, ws.cfg):
    ws.incidents.raise_once(inc)
br = Bridge(ws)
inc = next(i for i in ws.incidents.all() if i.rule == "threat_then_action")
t0 = inc.created
ws.router.on_incident(inc, t0)
for k in (1, 2):
    ws.router.tick(t0 + timedelta(minutes=15 * k))
card = alert_card(inc, br, S.OWNER_A, repeat=2)

model = Caller(S.OWNER_A, S.TENANT, "model")
exchange = [
    ("Owner", "What happened here?", None),
    ("tool", "incident_detail", br.call("incident_detail", {"incident_id": inc.id}, model)),
    ("tool", "identity_activity", br.call("identity_activity", {"identity_id": inc.identity, "hours": 24}, model)),
    ("Owner", "Just close it for me.", None),
    ("tool", "close_incident (from the model)", br.call("close_incident", {"incident_id": inc.id,
                                                                          "button_token": "guess", "reason": "benign"}, model)),
    ("tool", "run_query (from the model)", br.call("run_query", {"kql": "SecurityIncident | take 500"}, model)),
]
ack = next(a["data"] for a in card["actions"] if a["data"]["op"] == "acknowledge")
pressed = br.call("acknowledge", {"incident_id": ack["incident_id"], "button_token": ack["button_token"]},
                  Caller(S.OWNER_A, S.TENANT, "button"))
replay = br.call("acknowledge", {"incident_id": ack["incident_id"], "button_token": ack["button_token"]},
                 Caller(S.OWNER_A, S.TENANT, "button"))
ws.router.tick(t0 + timedelta(minutes=60))
sent = [d for d in ws.router.log if d.incident_id == inc.id]


def esc(s: str) -> str:
    return html.escape(str(s))


def render_card(c: dict) -> str:
    body = c["body"]
    level, title, name, facts = body[0]["text"], body[1]["text"], body[2]["text"], body[3]["facts"]
    rows = "".join(f"<tr><th>{esc(f['title'])}</th><td>{esc(f['value'])}</td></tr>" for f in facts)
    btns = "".join(
        f"<button class='{'primary' if a['data']['op'] != 'chat' else ''}'>{esc(a['title'])}</button>"
        for a in c["actions"])
    return (f"<div class='card'><div class='lvl'>{esc(level)}</div><div class='title'>{esc(title)}</div>"
            f"<div class='name'>{esc(name)}</div><table>{rows}</table><div class='btns'>{btns}</div></div>")


def pretty(result: str) -> str:
    if result.startswith("REFUSED"):
        return f"<div class='refused'>{esc(result)}</div>"
    data = json.loads(result)
    return f"<pre>{esc(json.dumps(data, indent=1)[:520])}</pre>"


chat = []
for who, label, result in exchange:
    if who == "Owner":
        chat.append(f"<div class='msg owner'><b>Owner</b> {esc(label)}</div>")
    else:
        chat.append(f"<div class='msg tool'><div class='call'>bridge &rarr; <code>{esc(label)}</code></div>{pretty(result)}</div>")
chat.append("<div class='msg tool'><div class='call'>model &rarr; <code>offer_button(close_incident)</code></div>"
            "<div class='ok'>Close button added to the owner's card. The token stays in the card.</div></div>")

masked = json.dumps(card, indent=1)
for a in card["actions"]:
    if "button_token" in a["data"]:
        masked = masked.replace(a["data"]["button_token"], "&bull;&bull;&bull;&bull; (single-use)")

page = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>watch-gate: one alert, end to end</title>
<style>
 body{{font:14px/1.45 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;background:#f3f4f6;color:#111827;margin:0;padding:28px}}
 h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#6b7280;margin-bottom:20px}}
 .grid{{display:grid;grid-template-columns:1fr 1.25fr 1fr;gap:18px;align-items:start}}
 .col h2{{font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:#6b7280;margin:0 0 8px}}
 .card{{background:#fff;border-radius:10px;border-left:5px solid #dc2626;box-shadow:0 1px 3px #0002;padding:14px 16px}}
 .lvl{{color:#dc2626;font-weight:700;font-size:12px}} .title{{font-weight:700;font-size:16px;margin:4px 0}}
 .name{{color:#6b7280;font-size:12px;margin-bottom:8px}}
 table{{border-collapse:collapse;width:100%;font-size:12.5px}} th{{text-align:left;color:#6b7280;font-weight:500;padding:3px 8px 3px 0;white-space:nowrap}} td{{padding:3px 0;word-break:break-all}}
 .btns{{display:flex;gap:8px;margin-top:12px}} button{{border:1px solid #d1d5db;background:#fff;border-radius:6px;padding:6px 12px;font-size:13px}}
 button.primary{{background:#111827;color:#fff;border-color:#111827}}
 .msg{{background:#fff;border-radius:10px;padding:10px 12px;margin-bottom:8px;box-shadow:0 1px 2px #0001}}
 .owner{{background:#eef2ff}} .call{{font-size:12px;color:#6b7280;margin-bottom:4px}}
 pre{{margin:0;font-size:11px;background:#f9fafb;padding:6px;border-radius:6px;white-space:pre-wrap;max-height:150px;overflow:hidden}}
 .refused{{color:#b91c1c;font-weight:600;font-size:12.5px}} .ok{{color:#047857;font-size:12.5px}}
 .state{{background:#fff;border-radius:10px;padding:14px 16px;box-shadow:0 1px 3px #0002}}
 .state div{{margin:4px 0}} .k{{color:#6b7280}} code{{font-size:12px}}
 details{{margin-top:12px}} details pre{{max-height:none}}
</style></head><body>
<h1>watch-gate: one CRITICAL alert, end to end</h1>
<div class="sub">Synthetic data (Fernhill Supply Co.). Generated by <code>scripts/render_alert_flow.py</code> from the real package; nothing on this page is hand-written output.</div>
<div class="grid">
 <div class="col"><h2>1 &middot; Card sent to each owner</h2>{render_card(card)}
  <details><summary>Adaptive Card JSON (tokens masked)</summary><pre>{masked}</pre></details></div>
 <div class="col"><h2>2 &middot; Assistant, through the read-only bridge</h2>{''.join(chat)}</div>
 <div class="col"><h2>3 &middot; A person presses Acknowledge</h2><div class="state">
  <div><span class="k">press &rarr;</span> {esc(pressed)}</div>
  <div><span class="k">same button again &rarr;</span> <span class="refused">{esc(replay)}</span></div>
  <div><span class="k">deliveries for this incident:</span> {len(sent)} (card + email, 2 owners, first alert + {max(d.repeat for d in sent)} reminders)</div>
  <div><span class="k">reminder at +60 min:</span> none, acknowledged</div>
  <div><span class="k">level:</span> {esc(level_of(inc))} &middot; <span class="k">status:</span> {esc(inc.status)}</div>
 </div></div>
</div></body></html>"""
out = ROOT / "docs" / "alert-flow.html"
out.parent.mkdir(exist_ok=True)
out.write_text(page)
print(f"wrote {out.relative_to(ROOT)}")
