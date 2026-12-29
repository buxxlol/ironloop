"""Windows PCs: what to collect, and what counts as a weakness."""

import ipaddress
import json
import ntpath
import re
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import files
from .actions import UNQUOTED, ActionError, command
from .checks import RISKY_PORTS, Facts, find_apps, find_secrets
from .hosts import Host, attempt
from .model import Finding, Report

PROFILES = {"Domain": 1, "Private": 2, "Public": 4}


def _cells(line: str) -> list[str]:
    """One entry per terminal column: a Chinese letter fills two, and an accent joins the letter before."""
    cells = []
    for letter in line:
        if cells and unicodedata.category(letter) in ("Mn", "Me", "Cf"):
            cells[-1] += letter
        else:
            cells += [letter, ""] if unicodedata.east_asian_width(letter) in "WF" else [letter]
    return cells


def parse_winget(text: str) -> tuple[list[dict], bool]:
    """Returns the outdated apps, and whether winget said it could not check them all.

    The words change with the Windows language, so columns are found by position. A second table
    lists apps that have to be updated by name, and those are just as out of date.
    """
    rows = [line.split("\r")[-1] for line in text.replace("\r\n", "\n").split("\n")]
    tables = [i for i, row in enumerate(rows) if i and re.fullmatch(r"-{20,}\s*", row)]
    # A source that failed is only a warning above the table, ending in the source's name.
    above = rows[:tables[0] - 1] if tables else rows
    partial = "--include-unknown" in text or any(
        re.search(r"\b(winget|msstore)\W*$", row) for row in above)
    apps = []
    for index in tables:
        header, lines = _cells(rows[index - 1]), [_cells(row) for row in rows[index + 1:]]

        def begins(line, at):
            return len(line) > at and line[at] not in (" ", "") and (not at or line[at - 1] in (" ", ""))

        # Some languages have two words in a heading, so a column has to start in the first app too.
        starts = [i for i in range(len(header)) if begins(header, i) and lines and begins(lines[0], i)]
        if len(starts) < 4:
            partial = True
            continue
        for line in lines:
            if not all(begins(line, at) for at in starts[:4]):
                break  # a blank line, or the summary under the table
            cells = ["".join(line[a:b]).strip() for a, b in zip(starts, starts[1:] + [None])]
            apps.append(dict(zip(("name", "id", "installed", "available"), cells)))
    return apps, partial


def _winget() -> tuple[list[dict], bool]:
    # Fails if the owner has not accepted winget's terms. That is theirs to do, so it is not checked.
    return parse_winget(command(["winget", "upgrade", "--disable-interactivity"], 90))


def _reaches_many(address: str) -> bool:
    """Whether a rule's address covers more than one chosen device."""
    try:
        network = ipaddress.ip_network(address, strict=False)
        return network.num_addresses > 1 and not network.is_loopback
    except ValueError:
        low, dash, high = address.partition("-")
        # LocalSubnet, Internet and Intranet, but not DNS, DHCP, DefaultGateway or Ply2Renders
        return low != high if dash else "net" in address.lower()


def parse_rule(text: str) -> dict | None:
    """Reads a rule as Windows stores it. None if it cannot decide what your network can reach."""
    fields: dict[str, list[str]] = {}
    for part in text.split("|"):
        name, _, value = part.partition("=")
        fields.setdefault(name, []).append(value)

    def values(*starts: str) -> list[str]:
        return [v for name, found in fields.items() if name.startswith(starts) for v in found]

    first = {name: found[0] for name, found in fields.items()}
    if first.get("Protocol", "6") not in ("6", "256"):
        return None
    allow, remote = first.get("Action") == "Allow", values("RA4", "RA6")
    if values("TTK", "Security"):
        return None  # only for Wi-Fi Direct and similar links, or for devices that prove who they are
    if allow and remote and not any(map(_reaches_many, remote)):
        return None
    if not allow and (remote or values("RPort", "LA4", "LA6", "IF", "LUAuth", "RMAuth", "RUAuth")):
        return None  # blocks only some connections, so others still get in
    ports = ["135" if port.upper() == "RPC-EPMAP" else port for port in values("LPort")]
    return {"name": first.get("Name", ""), "allow": allow, "ports": ",".join(ports),
            "app": first.get("App", ""), "service": first.get("Svc", ""),
            "package": first.get("PFN") or first.get("AppPkgId", ""),
            "profiles": sum(PROFILES.get(name, 0) for name in set(values("Profile"))) or 7}


class WindowsHost(Host):
    kind, id, label = "windows", "this-pc", "this PC"

    def __init__(self, folder: str | None = None):
        self.folder = folder

    def collect(self) -> dict:
        script = Path(__file__).with_name("collect.ps1")
        with ThreadPoolExecutor() as pool:
            main = pool.submit(command, ["powershell.exe", "-NoProfile", "-NonInteractive",
                                         "-ExecutionPolicy", "Bypass", "-File", str(script)], 90)
            winget = pool.submit(attempt, _winget)
            skipped = []
            secrets = (pool.submit(attempt, files.tokens, self.folder, skipped)
                       if self.folder else None)
            facts = json.loads(main.result())
            facts["apps"], facts["apps_partial"] = winget.result() or (None, False)
            facts["secrets"] = secrets.result() if secrets else None
            facts["skipped"] = skipped
        if facts["rules"] is not None:
            facts["rules"] = [rule for rule in map(parse_rule, facts["rules"]) if rule]
        facts["active"] = facts["active"] or 7  # unknown network type: assume every rule set applies
        return facts

    def ready(self, action: dict) -> None:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise ActionError("Windows only allows this from an administrator window. Close "
                              "ironloop, right-click Terminal, choose Run as administrator, and "
                              "start ironloop there.")


def _covers(rule: dict, item: dict) -> bool:
    """Whether a firewall rule is about this program and port."""
    ports, exe, process = rule["ports"] or "*", item["exe"] or "", (item["process"] or "").lower()
    if ports != "*":
        for part in ports.split(","):
            low, _, high = part.strip().partition("-")
            if low.isdigit() and int(low) <= item["port"] <= int(high if high.isdigit() else low):
                break
        else:
            return False
    service, running = (rule.get("service") or "").lower(), item.get("services")
    if service and running is not None:
        if not running or service != "*" and service not in map(str.lower, running):
            return False
    if rule.get("package"):
        # A Store app's folder is Name_Version_Type__Publisher, and the rule has Name_Publisher.
        folder = re.search(r"\\WindowsApps\\([^\\_]+)_[^\\]*_([^\\_]+)\\", exe, re.IGNORECASE)
        return bool(folder) and "_".join(folder.groups()).lower() == rule["package"].lower()
    app = ntpath.expandvars(rule["app"] or "").lower()
    if not app:
        return True
    if app == "system" or not exe:
        # Windows hides the path of programs running as administrator, but not their name.
        return ntpath.basename(app).removesuffix(".exe") == process
    return app == exe.lower()


def reachable(item: dict, firewall: dict, inbound: dict, rules: list, active: int) -> bool:
    """Decides as Windows does, for each network type in use: block rules, allow rules, the default."""
    for name, bit in PROFILES.items():
        if not active & bit:
            continue
        if not firewall.get(name, True):
            return True
        covering = [r for r in rules if r["profiles"] & bit and _covers(r, item)]
        if inbound.get(name) == "none" or any(not rule["allow"] for rule in covering):
            continue
        if covering or inbound.get(name) == "all":
            return True
    return False


def _unquoted(path: str) -> re.Match | None:
    """Splits a service's command into program and options, if the program needs quotes and has none."""
    match = UNQUOTED.fullmatch(path)
    return match if match and " " in ntpath.expandvars(match[1]) else None


# A program or script, so that a log file in a temporary folder does not count.
TEMPORARY = re.compile(r'(\\(temp|tmp|downloads)\\|%te?mp%\\)[^"]*'
                       r'\.(exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|dll|msi|jar|py|pyw)\b',
                       re.IGNORECASE)


def check(facts: Facts, report: Report, intel) -> None:
    add = report.findings.append
    firewall = facts.get("firewall", "Windows Firewall", {})
    other = facts.facts.get("other_firewall")
    for profile, on in firewall.items():
        if not on and not other:
            add(Finding("win.firewall", profile, 3,
                        f"The firewall is off for {profile.lower()} networks",
                        action={"kind": "win.firewall", "args": {"profile": profile, "on": True}},
                        warning="A program that relied on the firewall being off may ask for access."))

    rdp = facts.get("rdp", "Remote Desktop", False)
    if rdp:
        nla = facts.get("nla", "Remote Desktop's sign-in check", True)
        add(Finding("win.rdp", "", 3 if nla else 4, "Remote Desktop is turned on",
                    action={"kind": "win.rdp", "args": {"on": False}},
                    warning="Skip this if you connect to this PC from another device. If you are "
                            "connected that way now, you will be cut off."))

    rules = facts.get("rules", "Firewall rules", [])
    inbound = facts.facts.get("inbound") or {}
    listening = facts.get("listening", "Open ports", [])
    if other:
        report.unchecked.append("Open ports (another firewall decides)")
        listening = []
    seen = set()
    for item in listening:
        port = item["port"]
        if port in seen or (port == 3389 and rdp):
            continue
        # Windows hands out ports from 49152 up at random, so they would be new on every restart.
        # One that a rule opens by number was chosen by someone.
        if port >= 49152 and not any(r["allow"] and (r["ports"] or "*") != "*" and _covers(r, item)
                                     for r in rules):
            continue
        if not reachable(item, firewall, inbound, rules, facts.facts["active"]):
            continue
        seen.add(port)
        label, severity, _ = RISKY_PORTS.get(port, ("A program", 1, 1))
        add(Finding("win.port", str(port), severity,
                    f"{label} accepts connections from your network (port {port})",
                    f"Opened by {item['process'] or 'an unknown program'}",
                    {"kind": "win.block_port", "args": {"port": port, "on": True}},
                    "Other devices will no longer be able to use this program."))

    if facts.get("smb1", "Old file sharing (SMB1)", False):
        add(Finding("win.smb1", "", 4, "The old SMB1 file sharing is on",
                    action={"kind": "win.smb1", "args": {"on": False}},
                    warning="Very old printers and network drives may stop working."))
    if facts.get("guest", "Guest account", False):
        add(Finding("win.guest", "", 3, "The guest account is on",
                    action={"kind": "win.guest", "args": {"on": False}}))
    for share in facts.get("shares", "Shared folders", []):
        if share["everyone"]:
            add(Finding("win.share", share["name"], 3 if share["everyone"] != "Read" else 2,
                        "A folder is shared with everyone",
                        f"{share['name']}: everyone has {share['everyone'].lower()} access",
                        # Special permissions could not be put back exactly, so those are by hand.
                        {"kind": "win.share", "args": {"name": share["name"], "on": False,
                                                       "access": share["everyone"]}}
                        if share["everyone"] in ("Full", "Change", "Read") else None,
                        "People who use this folder will need their own access."))
    if not facts.get("antivirus", "Antivirus", True):
        add(Finding("win.antivirus", "", 4, "No antivirus is running"))
    if not facts.get("uac", "Admin prompts (UAC)", True):
        add(Finding("win.uac", "", 3, "Admin prompts are turned off"))
    if facts.get("autologon", "Automatic sign-in", False):
        add(Finding("win.autologon", "", 3, "Your Windows password is stored as plain text"))
    for service in facts.get("services", "Services", []):
        match = _unquoted(service["path"])
        # Harmless when nobody but an administrator can add a file along the path.
        if match and service.get("plantable") is not False:
            fixed = f'"{match[1]}"{match[2]}'
            add(Finding("win.service_path", service["name"], 2, "A service path has no quotes",
                        f"{service['name']}: {service['path']}",
                        {"kind": "win.service_path", "args": {
                            "name": service["name"], "old": service["path"], "new": fixed}}))
        if service["writable"] is None and "Some service files" not in report.unchecked:
            report.unchecked.append("Some service files")
        if service["writable"]:
            add(Finding("win.service_writable", service["name"], 4,
                        "Any program could replace a service's file",
                        f"{service['name']}: {service['path']}"))
    for item in facts.get("startup", "Startup programs", []):
        if TEMPORARY.search(item["command"]):
            add(Finding("win.startup", item["name"], 3, "A program starts from a temporary folder",
                        f"{item['name']}: {item['command']}"))
    days = facts.get("update_days", "Windows updates", 0)
    if days > 45:
        add(Finding("updates", "", 3, f"No monthly Windows update installed for {days} days"))
    find_apps(facts.get("apps", "Outdated apps", []), report, intel)
    if facts.facts.get("apps_partial"):
        report.unchecked.append("Some apps winget could not check")
    find_secrets(facts, report)
