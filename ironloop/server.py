"""The dashboard's local server. Only this computer can reach it, and only with the page's token."""

import hmac
import json
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import ai
from .actions import ActionError
from .checks import CATALOGUE
from .engine import Engine
from .names import AGENTS, PRODUCT

WEB = Path(__file__).with_name("web")
PAGES = {
    "/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"), "/icon.svg": ("icon.svg", "image/svg+xml"),
}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "img-src 'self'; connect-src 'self'; base-uri 'none'; "
                               "form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
WATCH_EVERY = 600  # seconds
ASKING = threading.Lock()  # one question at a time, so the ones overtaken while waiting are skipped


class Desk:
    """One machine on the dashboard, and the single job that may be running on it."""

    def __init__(self, engine: Engine, model: str | None):
        self.engine, self.model = engine, model
        self.busy = self.error = ""
        self.advice: dict | None = None
        self.thinking = self.watching = False
        self.asked: list[str] = []  # the findings the AI was last asked about
        self.tried = 0.0
        self.lock = threading.Lock()

    def start(self, job: str, target: str = "") -> bool:
        with self.lock:
            if self.busy:
                return False
            self.busy, self.error, self.tried = job, "", time.time()
        threading.Thread(target=self._run, args=(job, target), daemon=True).start()
        return True

    def _run(self, job: str, target: str) -> None:
        try:
            if job in ("fix", "undo"):
                getattr(self.engine, job)(target)
            else:
                self.engine.scan(quiet=job == "watch")
        except ActionError as error:
            self.error = str(error)
        except Exception as error:  # a crash here must not leave the page stuck on "busy"
            self.error = f"Something went wrong: {error}"
        finally:
            self.busy = ""
        self._advise()

    def _advise(self) -> None:
        if not self.model:
            return
        findings, routes = list(self.engine.report.findings), self.engine.routes()
        asked = [f.id for f in findings]
        if (self.advice or self.thinking) and self.asked == asked:
            return
        self.advice, self.thinking, self.asked = None, True, asked
        try:
            with ASKING:
                answer = self.asked is asked and ai.advise(
                    self.engine.host.kind, findings, routes, self.model)
            # Something may have been fixed while the AI was thinking; old advice would mislead.
            if answer and asked == [f.id for f in self.engine.report.findings]:
                self.advice = answer | {"asked": asked}
        finally:
            if self.asked is asked:  # a newer question may still be waiting for its answer
                self.thinking = False

    def state(self) -> dict:
        engine, report = self.engine, self.engine.report  # one report, even if a scan ends meanwhile
        return {
            "id": engine.host.id, "label": engine.host.label, "kind": engine.host.kind,
            "practice": engine.journal.path is None, "scanned_at": engine.scanned_at,
            "busy": self.busy, "error": self.error, "watching": self.watching,
            "thinking": self.thinking, "advice": self.advice, "has_ai": bool(self.model),
            "unchecked": report.unchecked, "events": engine.events[-60:],
            "findings": [{
                "id": f.id, "name": CATALOGUE[f.check].name, "severity": f.severity,
                "title": f.title, "detail": f.detail, "why": CATALOGUE[f.check].why,
                "manual": CATALOGUE[f.check].manual, "fixable": bool(f.action),
                "warning": f.warning,
            } for f in report.findings],
            "routes": engine.routes()[:5],
            "history": [{k: e[k] for k in ("id", "title", "status", "time")}
                        for e in engine.history()[:20]],
        }


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this option would let another program take over a port that is already in use.
    allow_reuse_address = sys.platform != "win32"


def make_server(desks: list[Desk], port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    token = secrets.token_urlsafe(24)
    by_id = {desk.engine.host.id: desk for desk in desks}

    class Handler(BaseHTTPRequestHandler):
        timeout = 30  # seconds, so a caller that never finishes cannot hold a thread for ever
        server_version, sys_version = PRODUCT, ""

        def log_message(self, *_args) -> None:
            pass

        def send(self, code: int, body: bytes, kind: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def allowed(self) -> bool:
            # Another website can point its own domain at 127.0.0.1, so the name is checked too.
            here = {f"{name}:{self.server.server_port}" for name in ("127.0.0.1", "localhost")}
            given = self.headers.get("X-Token", "").encode()
            return self.headers.get("Host") in here and hmac.compare_digest(given, token.encode())

        def do_GET(self) -> None:
            if self.path in PAGES:
                name, kind = PAGES[self.path]
                self.send(200, (WEB / name).read_bytes(), kind)
            elif self.path != "/api/state":
                self.send(404, b"{}")
            elif not self.allowed():
                self.send(403, b"{}")
            else:
                self.send(200, json.dumps({
                    "product": PRODUCT, "agents": AGENTS, "watch_every": WATCH_EVERY,
                    "desks": [d.state() for d in desks],
                }).encode())

        def do_POST(self) -> None:
            if not self.allowed():
                self.send(403, b"{}")
                return
            try:
                size = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(size)) if 0 < size < 10_000 else {}
                desk, target = by_id[body["desk"]], str(body.get("target", ""))
            except (ValueError, KeyError, TypeError, RecursionError):
                self.send(400, b"{}")
                return
            job = self.path.removeprefix("/api/")
            if job == "watch":
                desk.watching = bool(body.get("on"))
                started = True
            elif job in ("scan", "fix", "undo"):
                started = desk.start(job, target)
            else:
                self.send(404, b"{}")
                return
            self.send(200 if started else 409, b"{}")

    return LocalServer(("127.0.0.1", port), Handler), token


def watch(desks: list[Desk], every: int = WATCH_EVERY) -> None:
    while True:
        time.sleep(5)
        for desk in desks:
            if desk.watching and time.time() - desk.tried > every:
                desk.start("watch")
