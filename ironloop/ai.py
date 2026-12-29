"""Optional local AI, through Ollama. It ranks and explains. It cannot run or change anything.

It is only sent ironloop's own fixed wording and numbered labels. Names, paths and file contents from
the machine are never included, so a booby-trapped file has no way to talk to it. Its answer can
only point at labels it was given; everything else in the answer is shown as plain text.
"""

import http.client
import json
import re
import time
import urllib.request

from .checks import CATALOGUE

URL = "http://127.0.0.1:11434"
# Never through a proxy: the list of weaknesses must not leave this machine.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
WAIT = 300  # seconds. The first answer after a restart waits for the model to load from disk.
LONGEST = 400  # tokens. A normal answer is about 100; without a limit a small model can run on.

PROMPT = """You are the red team planner in a tool that helps people secure their own computer.
You are given weaknesses (F1, F2...) and attack routes (R1, R2...).
- next_route: the route a real attacker would most likely try first.
- why: one or two short sentences on why, in plain English for a beginner.
- fix_first: up to three weaknesses to fix first, best first. Prefer ones that break several routes.
- summary: one or two short sentences on how exposed this machine is. Never say it is fully secure.
Only use facts you were given. Do not give attack instructions."""


BAD_ANSWER = (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError,
              RecursionError)


def _call(path: str, body: dict | None = None, timeout: int = WAIT) -> dict:
    data = json.dumps(body).encode() if body else None
    request = urllib.request.Request(URL + path, data, {"Content-Type": "application/json"})
    end, text = time.monotonic() + timeout, b""
    with OPENER.open(request, timeout=timeout) as reply:
        while part := reply.read1(65536):
            text += part
            if len(text) > 1_000_000 or time.monotonic() > end:
                raise OSError("the answer was too long or too slow")
    return json.loads(text)


def pick_model(wanted: str | None = None) -> str | None:
    """The model asked for, or else the smallest: this job is easy, and small ones fit most graphics
    cards. Ollama also lists models that run on other computers, and those are never used."""
    try:
        models = [m for m in _call("/api/tags", timeout=3)["models"]
                  if not m.get("remote_host") and not m["name"].endswith("cloud")
                  and "completion" in m.get("capabilities", ["completion"])]
        if wanted:
            return next((m["name"] for m in models if m["name"] in (wanted, f"{wanted}:latest")), None)
        return min(models, key=lambda m: m["size"])["name"] if models else None
    except BAD_ANSWER:
        return None


def question(kind: str, findings: list, routes: list) -> dict:
    labels = {f.id: f"F{n}" for n, f in enumerate(findings, 1)}
    return {
        "machine": kind,
        "weaknesses": {labels[f.id]: {
            "title": f.title, "severity_1_to_4": f.severity, "why": CATALOGUE[f.check].why,
        } for f in findings},
        "routes": {f"R{n}": {
            "gets": r["goal_label"], "score": r["score"],
            "steps": [{"text": s["text"], "uses": labels.get(s["finding"])} for s in r["steps"]],
        } for n, r in enumerate(routes, 1)},
    }


def _text(value) -> str:
    if not isinstance(value, str):
        return ""
    # Hidden characters can reorder or disguise the text around them.
    return "".join(c for c in re.sub(r"\s+", " ", value) if c.isprintable()).strip()[:400]


def advise(kind: str, findings: list, routes: list, model: str) -> dict | None:
    """None if there is no usable answer. The rest of the tool works the same without it."""
    findings, routes = findings[:20], routes[:5]
    if not findings or not routes:
        return None
    asked = question(kind, findings, routes)
    finding_labels, route_labels = list(asked["weaknesses"]), list(asked["routes"])
    schema = {
        "type": "object", "required": ["next_route", "why", "fix_first", "summary"],
        "properties": {
            "next_route": {"enum": route_labels}, "why": {"type": "string"},
            "fix_first": {"type": "array", "items": {"enum": finding_labels}, "maxItems": 3},
            "summary": {"type": "string"},
        },
    }
    try:
        reply = _call("/api/chat", {
            "model": model, "stream": False, "think": False, "format": schema,
            "options": {"temperature": 0, "num_ctx": 8192, "num_predict": LONGEST},
            "messages": [{"role": "system", "content": PROMPT},
                         {"role": "user", "content": json.dumps(asked)}],
        })
        answer = json.loads(reply["message"]["content"])
        route = answer["next_route"]
        first = answer["fix_first"]
    except BAD_ANSWER:
        return None
    if route not in route_labels or not isinstance(first, list):
        return None
    picks = [findings[finding_labels.index(x)].id for x in first if x in finding_labels]
    return {
        "route": routes[route_labels.index(route)]["id"], "fix_first": list(dict.fromkeys(picks))[:3],
        "why": _text(answer.get("why")), "summary": _text(answer.get("summary")), "model": model,
    }
