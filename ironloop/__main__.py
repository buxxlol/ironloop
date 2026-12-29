import argparse
import json
import re
import sys
import threading
import webbrowser
from pathlib import Path

from . import ai, hosts, intel, practice, server
from .actions import ActionError
from .bots import BotHost
from .checks import CATALOGUE
from .engine import HOME, Engine, Journal
from .model import Finding
from .names import AGENTS, PRODUCT

RUN = f"{Path(sys.executable).stem} -m ironloop"  # works installed or from a copied folder
LEVELS = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}


def parse(args: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="ironloop", description="Find the ways into your own "
                                     "machine, close them, and prove they are closed.")
    jobs = parser.add_subparsers(dest="job")
    real = argparse.ArgumentParser(add_help=False)
    real.add_argument("--bot", action="append", default=[], metavar="FOLDER",
                      help="also check the Discord bot in this folder (can be repeated)")
    real.add_argument("--only-bot", action="store_true", help="check the bots and not this machine")
    real.add_argument("--folder", help="also look for passwords and tokens in this folder's files")
    real.add_argument("--server-fixes", action="store_true", help="Linux: also offer SSH and firewall "
                      "fixes. Not yet tried on a real server, and a mistake could lock you out")
    page = argparse.ArgumentParser(add_help=False)
    page.add_argument("--port", type=int, default=8737, help="port for the page (default: 8737)")
    page.add_argument("--model", help="Ollama model to use (default: the smallest on this machine)")
    page.add_argument("--no-ai", action="store_true", help="do not ask a local AI for advice")
    page.add_argument("--no-open", action="store_true", help="do not open a browser")
    jobs.add_parser("practice", parents=[page], help="try it on made-up machines; changes nothing")
    jobs.add_parser("dashboard", parents=[real, page], help="check this machine in the browser")
    scan = jobs.add_parser("scan", parents=[real], help="check once in the terminal; changes nothing")
    scan.add_argument("--json", action="store_true", help="print the result for other programs")
    fix = jobs.add_parser("fix", parents=[real], help="fix one weakness, by its ID from a scan")
    fix.add_argument("id", help="the weakness ID that scan printed, in quotes")
    undo = jobs.add_parser("undo", parents=[real], help="undo a fix, by the ID that fix printed")
    undo.add_argument("id", help="the ID that fix printed")
    options = parser.parse_args(args)
    if not options.job:
        parser.print_help()
        sys.exit(0)
    return options


def engines(options: argparse.Namespace) -> list[Engine]:
    if options.job == "practice":
        return [Engine(host, Journal(None), practice.INTEL) for host in practice.hosts()]
    chosen = [] if options.only_bot else [hosts.this_machine(options.folder, options.server_fixes)]
    chosen += [BotHost(folder) for folder in options.bot]
    if not chosen:
        raise ActionError("--only-bot needs at least one --bot FOLDER")
    journal = Journal(HOME / "journal.json")
    if options.only_bot or options.job == "undo":  # neither looks at which apps are outdated
        return [Engine(host, journal) for host in chosen]
    data = intel.load(HOME / "exploits.json")
    if data is None:
        print("Could not get exploit data, so outdated apps are not ranked.", file=sys.stderr)
    return [Engine(host, journal, data) for host in chosen]


def dashboard(options: argparse.Namespace) -> None:
    model = None if options.no_ai else ai.pick_model(options.model)
    if options.model and not model and not options.no_ai:
        print(f"Ollama has no model called {options.model} on this machine, so there will be no AI "
              "advice. Everything else works the same.", file=sys.stderr)
    desks = [server.Desk(engine, model) for engine in engines(options)]
    try:
        http, token = server.make_server(desks, options.port)
    except (OSError, OverflowError) as error:
        raise ActionError(f"port {options.port} cannot be used, perhaps because {PRODUCT} is already "
                          "running. Pick another with --port") from error
    address = f"http://127.0.0.1:{http.server_port}/#{token}"
    for desk in desks:
        desk.start("scan")
    threading.Thread(target=server.watch, args=(desks,), daemon=True).start()
    print(f"{PRODUCT} is running. Open {address}")
    print("Keep that link private. Press Ctrl+C to stop.", flush=True)
    if sys.platform.startswith("linux"):
        print(f"On a server? Run this on your own computer first, then open the link there:\n"
              f"  ssh -L {http.server_port}:127.0.0.1:{http.server_port} YOU@YOUR-SERVER", flush=True)
    elif not options.no_open:
        webbrowser.open(address)
    try:
        http.serve_forever()
    except KeyboardInterrupt:
        pass


def plain(text: str) -> str:
    """Names from the machine could hold codes that change what a terminal shows."""
    return "".join(c if c.isprintable() else "?" for c in text)


def how_to_fix(finding: Finding, bot: bool = False) -> str:
    if not finding.action:
        return f"By hand: {CATALOGUE[finding.check].manual}"
    # An ID can hold a file's name, and a hostile name must never become part of a pasted command.
    if not re.fullmatch(r"[\w.:/\\ @+-]*[\w.]", finding.id):
        return f"Fix: use \"{RUN} dashboard\", because its name has unusual characters"
    more = " --only-bot --bot FOLDER" if bot else ""
    if finding.action["kind"] in ("nix.ssh", "nix.ufw", "nix.ufw_port"):
        more = " --server-fixes"
    return f'Fix: {RUN} fix "{finding.id}"{more}'


def show(engine: Engine) -> None:
    report = engine.report
    count = len(report.findings)
    print(f"\n{engine.host.label}: {count} weakness{'es' if count != 1 else ''} found")
    for f in report.findings:
        print(f"\n[{LEVELS[f.severity]}] {f.title}\n  {CATALOGUE[f.check].why}")
        if f.detail:
            print(f"  {plain(f.detail)}")
        print(f"  {how_to_fix(f, engine.host.kind == 'bot')}")
    for route in engine.routes()[:1]:
        print(f"\n{AGENTS['red']}'s most likely route: "
              + " > ".join(s["text"] for s in route["steps"]))
    if report.unchecked:
        print("\nNot checked: " + ", ".join(report.unchecked))


def main(args: list[str] | None = None) -> int:
    options = parse(args)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # an old terminal must not crash on a file's name
    try:
        if options.job in ("practice", "dashboard"):
            dashboard(options)
            return 0
        chosen = engines(options)
        if options.job == "undo":
            engine = next((e for e in chosen if any(x["id"] == options.id for x in e.history())),
                          None)
            if not engine:
                can = [f"  {x['id']}  {plain(x['title'])}" for e in chosen for x in e.history()
                       if x["status"] in ("closed", "started")]
                raise ActionError("\n".join(["no fix with that ID here (for a bot, add --bot FOLDER)",
                                             *(["You can undo these:"] if can else []), *can]))
            engine.undo(options.id)
            print("Undone.")
            return 0
        for engine in chosen:
            engine.scan()
        if options.job == "scan" and options.json:
            print(json.dumps([{"target": e.host.label, "unchecked": e.report.unchecked, "findings": [
                {"id": f.id, "severity": f.severity, "title": f.title, "detail": f.detail}
                for f in e.report.findings]} for e in chosen], indent=1))
        elif options.job == "scan":
            for engine in chosen:
                show(engine)
        else:
            engine = next((e for e in chosen
                           if any(f.id == options.id for f in e.report.findings)), None)
            if not engine:
                raise ActionError("that weakness is not there now")
            finding = engine.finding(options.id)
            if not finding.action:
                raise ActionError(f"fix this by hand: {CATALOGUE[finding.check].manual}")
            print("\n".join(filter(None, (finding.title, plain(finding.detail), finding.warning))))
            try:
                answer = input("Fix this now? Type yes: ")
            except EOFError:
                answer = ""
            if answer.strip().lower() != "yes":
                print("Nothing was changed.")
                return 1
            entry = engine.fix(options.id)
            if entry["status"] != "closed":
                print("The fix did not work, so it was undone.")
                return 1
            bot = " --only-bot --bot FOLDER" if engine.host.kind == "bot" else ""
            print(f"Closed. To undo it: {RUN} undo {entry['id']}{bot}")
    except ActionError as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"Something went wrong: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
