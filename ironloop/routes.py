"""Joins separate weaknesses into the routes an attacker could take, and ranks them.

The score orders routes. It is not the chance of being hacked.
"""

from .checks import CATALOGUE
from .model import Finding

EASE = {1: 0.2, 2: 0.45, 3: 0.7, 4: 0.9}
GOALS = {
    "admin": ("full control of the machine", 1.0),
    "bot": ("control of your bot", 0.9),
    "accounts": ("your accounts and tokens", 0.9),
    "data": ("your files", 0.6),
    "code": ("running programs of their choice", 0.6),
}
# Only the easiest ways to make each move are joined up. Hundreds of findings would otherwise make
# millions of routes, and the easiest ones always give the best routes.
WIDTH = 10
# Always possible, so a tidy machine is never shown as having no routes at all.
ALWAYS = {
    "windows": [("outside", "code", 0.3, "Trick you into opening a bad file", None)],
    "linux": [("outside", "code", 0.15, "Use a flaw in an app the server runs", None)],
    "bot": [("outside", "code", 0.1, "Slip bad code in through a package the bot uses", None),
            ("code", "bot", 0.9, "Read the bot's token from the running program", None)],
}


def rank(kind: str, findings: list[Finding]) -> list[dict]:
    edges = list(ALWAYS[kind])
    for finding in findings:
        check = CATALOGUE[finding.check]
        if check.needs:
            ease = max(EASE[finding.severity], finding.boost)
            edges.append((check.needs, check.gives, ease, check.step, finding.id))

    edges.sort(key=lambda e: -e[2])
    moves: dict[tuple, list] = {}
    for edge in edges:
        moves.setdefault(edge[:2], []).append(edge)
    edges = [edge for same in moves.values() for edge in same[:WIDTH]]

    found: list[dict] = []

    def walk(place: str, seen: set, steps: list, score: float) -> None:
        if place in GOALS and any(step["finding"] for step in steps):
            label, impact = GOALS[place]
            found.append({
                "id": ">".join(s["finding"] or "always" for s in steps),
                "goal": place, "goal_label": label, "steps": list(steps),
                "score": round(100 * score * impact),
            })
        for start, end, ease, text, finding_id in edges:
            if start == place and end not in seen:
                walk(end, seen | {end}, steps + [{"text": text, "finding": finding_id}], score * ease)

    walk("outside", {"outside"}, [], 1.0)
    found.sort(key=lambda r: (-r["score"], len(r["steps"]), r["id"]))
    return found
