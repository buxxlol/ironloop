import json
import os
import threading
import time
import uuid
from pathlib import Path

from . import actions, checks, routes
from .actions import ActionError
from .model import Finding, Report

# With sudo, HOME can still be the user's own folder. Root must not trust an undo list kept there.
HOME = (Path.home() if os.name == "nt" or os.geteuid() else Path("/root")) / ".ironloop"
FRESH = 30  # seconds a scan stays recent enough to work out an undo from
KINDS = {"windows": "win.", "linux": "nix.", "bot": "bot."}


class Journal:
    """The undo list. An entry is saved before its change is made, so a crash cannot lose it."""

    def __init__(self, path: Path | None):
        self.path = path  # None keeps it in memory, for practice mode
        self.entries: list[dict] = []
        self.lock = threading.RLock()  # every machine on the dashboard shares one list
        self.load()

    def load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            with self.lock:
                entries = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(entries, list) or not all(map(self._readable, entries)):
                raise ValueError
        except (OSError, ValueError, RecursionError) as error:
            raise ActionError(f"the undo list in {self.path} cannot be read, so nothing was changed. "
                              "Move that file somewhere else to start a new list") from error
        self.entries = entries

    @staticmethod
    def _readable(entry) -> bool:
        return (isinstance(entry, dict)
                and all(isinstance(entry.get(k), str) for k in ("id", "target", "title", "status"))
                and isinstance(entry.get("time"), (int, float)) and 0 <= entry["time"] < 1e11)

    def save(self, entry: dict) -> None:
        with self.lock:
            # Another ironloop may have saved since, so its entries are read first and kept.
            # shortcut: two saves in the same instant can still lose one, lock the file if that happens
            self.load()
            entries = [entry if e["id"] == entry["id"] else e for e in self.entries]
            if entry not in entries:
                entries.append(entry)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                actions.write_file(self.path, json.dumps(entries, indent=1))
            self.entries = entries


class Engine:
    def __init__(self, host, journal: Journal, intel=None):
        self.host, self.journal, self.intel = host, journal, intel
        self.facts: dict = {}
        self.report = Report()
        self.events: list[dict] = []
        self.scanned_at = 0.0
        self.plan = ""  # the red agent's current best route
        self.lock = threading.RLock()

    def say(self, team: str, text: str) -> None:
        self.events.append({"team": team, "text": text, "time": time.time()})
        del self.events[:-200]

    def scan(self, quiet: bool = False) -> Report:
        with self.lock:
            self._look(quiet)
            self._predict()
            return self.report

    def _look(self, quiet: bool = True) -> None:
        with self.lock:
            first, before = not self.scanned_at, {f.id for f in self.report.findings}
            if not quiet:
                self.say("pentest", f"Looking for ways into {self.host.label}.")
            facts = self.host.collect()
            self.report = checks.run(self.host.kind, facts, self.intel)
            self.facts = facts
            self.scanned_at = time.time()
            for finding in self.report.findings:
                if finding.id not in before:
                    self.say("pentest", ("Found: " if first else "New: ") + finding.title)
            now = {f.id for f in self.report.findings}
            if not quiet and not now:
                self.say("pentest", "None of my checks found a way in.")
            elif not quiet and now <= before:
                count = len(self.report.findings)
                self.say("pentest", f"{'Still' if now == before else 'Now'} {count} "
                                    f"weakness{'es' if count != 1 else ''}.")

    def _predict(self) -> None:
        best = next(iter(self.routes()), None)
        plan = " > ".join(step["text"] for step in best["steps"]) if best else ""
        if plan and plan != self.plan:
            self.say("red", f"My next move would be: {plan}.")
        elif self.plan and not plan:
            self.say("red", "None of my routes work any more.")
        self.plan = plan

    def routes(self) -> list[dict]:
        return routes.rank(self.host.kind, self.report.findings)

    def finding(self, finding_id: str) -> Finding:
        for finding in self.report.findings:
            if finding.id == finding_id:
                return finding
        raise ActionError("that weakness is not in the latest scan")

    def fix(self, finding_id: str) -> dict:
        """Apply one approved fix, then let the pentester check again. A fix that did not work is undone."""
        with self.lock:
            finding = self.finding(finding_id)
            if not finding.action:
                raise ActionError("this one has to be fixed by hand")
            if time.time() - self.scanned_at > FRESH:
                approved = finding.action
                self.scan(quiet=True)
                finding = self.finding(finding_id)
                if finding.action != approved:
                    raise ActionError("this has changed since the last scan, so nothing was done. "
                                      "Read it again, then fix it")
            entry = {
                "id": uuid.uuid4().hex[:8], "time": time.time(), "target": self.host.id,
                "finding": finding.id, "title": finding.title, "action": finding.action,
                "undo": actions.undo_for(finding.action, self.facts), "status": "started",
            }
            self.host.ready(finding.action)
            self.journal.save(entry)
            self.say("blue", f"Fixing: {finding.title}")
            try:
                self.host.apply(finding.action)
            except Exception as error:
                self.say("blue", f"The fix did not go through: {error}")
                if isinstance(error, actions.Unchanged):
                    self._finish(entry, "failed")
                else:  # it may have stopped halfway
                    self._take_back(entry, "failed")
                raise
            self.say("pentest", "Trying the same way in again.")
            try:
                self._look()
                unread = [n for n in actions.lookup(finding.action).proof if self.facts.get(n) is None]
            except Exception as error:
                unread = [str(error)]
            if unread:  # "could not check" must never be shown as closed
                raise ActionError("the change was made, but it could not be tested afterwards. "
                                  "Use Undo in the history if you do not want to keep it")
            if any(f.id == finding_id for f in self.report.findings):
                self.say("pentest", "It still works. That change is being undone.")
                self._take_back(entry, "did not work")
                self._look()
            else:
                self.say("pentest", f"Closed: {finding.title}")
                self._finish(entry, "closed")
            self._predict()  # after the result, so the story reads in order
            return entry

    def _take_back(self, entry: dict, status: str) -> None:
        try:
            self.host.apply(entry["undo"])
        except Exception as error:
            raise ActionError(f"part of that change may still be in place, because taking it back "
                              f"failed: {error}. Use Undo in the history to try again") from error
        self._finish(entry, status)

    def _check_undo(self, action: dict) -> None:
        """The undo list is an ordinary file, so an entry only counts if this machine could make it."""
        actions.lookup(action)
        folder = self.facts.get("folder", self.host.id.removeprefix("bot-"))
        if not action["kind"].startswith(KINDS[self.host.kind]) or (
                action["kind"] == "bot.gitignore" and action["args"]["folder"] != folder):
            raise ActionError("that undo does not belong to this machine")

    def undo(self, entry_id: str) -> dict:
        with self.lock:
            self.journal.load()
            entry = next((e for e in self.journal.entries
                          if e["id"] == entry_id and e["target"] == self.host.id), None)
            if not entry or entry["status"] not in ("closed", "started"):
                raise ActionError("there is nothing to undo there")
            self._check_undo(entry.get("undo"))
            self.host.ready(entry["undo"])
            self.host.apply(entry["undo"])
            self._finish(entry, "undone")
            self.say("blue", f"Undone: {entry['title']}")
            self.scan(quiet=True)
            return entry

    def _finish(self, entry: dict, status: str) -> None:
        entry["status"] = status
        self.journal.save(entry)

    def history(self) -> list[dict]:
        return [e for e in reversed(self.journal.entries) if e["target"] == self.host.id]
