"""Linux servers and VPSs: what to collect, and what counts as a weakness.

Most people run this over SSH on a server they cannot walk up to. A fix that could cut them off is
only offered when the facts prove it will not. In every other case they get the steps instead.
"""

import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import time
from dataclasses import replace
from pathlib import Path

from . import files
from .actions import ACTIONS, ActionError, command
from .checks import RISKY_PORTS, Facts, find_apps, find_secrets
from .hosts import Host, attempt
from .model import Finding, Report

REMOTE_CONTROL = (23, 3389, 5900)  # the owner may be using one of these to reach the server
# Interfaces the internet cannot reach. Rules for any other interface count as public.
PRIVATE_LINK = re.compile(r"(lo|wg|tun|tap|tailscale|zt|docker|br-|virbr|lxc|lxd|veth)")
STALE = 14 * 86400  # seconds


def _read(*args: str) -> str:
    return command(list(args))


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


# --- Ports and firewalls ---------------------------------------------------------------------------

def parse_ss(text: str) -> list[dict]:
    found = []
    for line in text.splitlines():
        cells = line.split()
        if len(cells) < 4:
            continue
        address, _, port = cells[3].rpartition(":")
        address = address.split("%")[0].strip("[]")
        if not port.isdigit():
            continue
        if address != "*":
            ip = ipaddress.ip_address(address)
            if (getattr(ip, "ipv4_mapped", None) or ip).is_loopback:
                continue
        # systemd holds a socket for the program it starts, so the other name says more.
        names = re.findall(r'\("([^"]+)",pid=', line)
        process = next((n for n in names if n != "systemd"), names[0] if names else "")
        found.append({"port": int(port), "process": process})
    return found


def _covers(target: str, port: int) -> bool:
    ports, _, protocol = target.partition("/")
    if protocol not in ("", "tcp"):
        return False
    if ports == "Anywhere":
        return True
    ends = [part.split(":") for part in ports.split(",")]
    return any(int(end[0]) <= port <= int(end[-1]) for end in ends)


def parse_ufw(text: str, ports: list[int]) -> tuple[str, list[int]]:
    """Reads `ufw status verbose`. Returns the state, and which of these ports anyone can reach."""
    state = re.search(r"^Status: (active|inactive)\s*$", text, re.MULTILINE)
    if state and state[1] == "inactive":
        return "inactive", []
    policy = re.search(r"^Default: (\w+) \(incoming\)", text, re.MULTILINE)
    if not state or not policy:
        raise ValueError("unknown ufw output")
    rules = []
    for line in text.splitlines():
        rule = re.match(r"(\S.*?)\s+(ALLOW|LIMIT|DENY|REJECT) IN\s+(.+)", line)
        if not rule or not rule[3].startswith("Anywhere"):
            continue  # a rule for one address says nothing about everyone else
        place, _, link = re.sub(r" \(.*\)", "", rule[1]).partition(" on ")
        words = place.split()
        address = "." in words[0] or (words[0].count(":") > 1 and "," not in words[0])
        target = "Anywhere" if address and len(words) == 1 else words[-1]
        opens = rule[2] in ("ALLOW", "LIMIT")
        # A block on one address or interface leaves the others open.
        if PRIVATE_LINK.match(link) or (not opens and (address or link)):
            continue
        rules.append((target, "(v6)" in line, opens))
    default = policy[1] == "allow"
    # The first rule that matches wins, and IPv4 and IPv6 have separate lists.
    reachable = [port for port in dict.fromkeys(ports) if any(
        next((opens for target, v6, opens in rules if v6 == family and _covers(target, port)), default)
        for family in (False, True))]
    return "open" if default else "active", reachable


def _reaches_block(chains: dict[str, str], starts: list[str]) -> bool:
    """True if a packet in one of these chains could be dropped. fail2ban's chains do not count:
    they block single addresses and leave every port open to everyone else."""
    seen, waiting = set(), list(starts)
    while waiting:
        name = waiting.pop()
        if name in seen or "f2b-" in name:
            continue
        seen.add(name)
        rules = chains.get(name, "")
        if re.search(r'"(drop|reject)"|"(DROP|REJECT)"|"@', rules):
            return True
        waiting += re.findall(r'"target": "([^"]+)"', rules)
    return False


def nft_blocks(text: str) -> bool:
    """Reads `nft -j list ruleset`: does anything filter what comes in?"""
    chains, starts = {}, []
    for item in json.loads(text)["nftables"]:
        for kind, value in item.items():
            table = f"{value.get('family')} {value.get('table')} "
            if kind == "chain" and value.get("hook") in ("input", "prerouting", "ingress"):
                if value.get("policy") == "drop":
                    return True
                starts.append(table + value["name"])
            elif kind == "rule":
                rule = json.dumps(value["expr"]).replace('"target": "', f'"target": "{table}')
                # Docker drops packets sent straight to a container's own address. Not a firewall.
                if value["chain"] == "PREROUTING" and '"daddr"' in rule:
                    continue
                name = table + value["chain"]
                # A set of banned addresses is a condition ("match"), not a verdict.
                chains[name] = chains.get(name, "") + re.sub(r'"right": "@[^"]*"', "", rule)
    return _reaches_block(chains, starts)


def iptables_blocks(text: str) -> bool:
    """The same question for `iptables-save`, for servers without the nft command."""
    if "is incompatible, use 'nft' tool" in text:
        raise ValueError("there are rules iptables cannot show")
    if re.search(r"^:INPUT DROP", text, re.MULTILINE):
        return True
    chains: dict[str, str] = {}
    for table in re.split(r"^\*", text, flags=re.MULTILINE):
        if table.startswith("filter"):
            for name, target in re.findall(r"^-A (\S+).* -[jg] (\S+)", table, re.MULTILINE):
                chains[name] = chains.get(name, "") + f'"{target}" "target": "{target}" '
    return _reaches_block(chains, ["INPUT"])


def _other_firewall() -> bool:
    nft = attempt(lambda: nft_blocks(_read("nft", "-j", "list", "ruleset")))
    if nft is None and shutil.which("nft"):
        raise ActionError("the firewall rules could not be read")
    found = [nft] if nft is not None else [iptables_blocks(_read("iptables-save"))]
    # nft cannot see rules made with the older kind of iptables.
    if "filter" in (attempt(_text, Path("/proc/net/ip_tables_names")) or ""):
        found.append(iptables_blocks(_read("iptables-legacy-save")))
    return any(found)


def _firewall(ports: list[int]) -> tuple[str, list[int]]:
    try:
        state, reachable = parse_ufw(_read("ufw", "status", "verbose"), ports)
    except ActionError:
        if any(os.path.exists(p) for p in ("/usr/sbin/ufw", "/sbin/ufw")):
            raise
        state, reachable = "missing", []
    if state in ("inactive", "missing") and _other_firewall():
        return "other", []
    return state, reachable


def firewall_doubts(added: str, defaults: str, client: str, udp: list[int]) -> list[str]:
    """Reasons why turning ufw on could cut the owner off, from `ufw show added`, its settings file,
    the address they connect from ("" if not over SSH) and the server's open UDP ports."""
    doubts = []
    if not added.strip().endswith("(None)"):
        doubts.append("ufw already has saved rules, and an old one could block SSH.")
    if not re.search(r'^IPV6="?yes', defaults, re.IGNORECASE | re.MULTILINE) or not re.search(
            r'^DEFAULT_INPUT_POLICY="?(DROP|REJECT)', defaults, re.MULTILINE):
        doubts.append("The settings in /etc/default/ufw are not the usual ones.")
    if client and not ipaddress.ip_address(client).is_global and udp:
        doubts.append("You may be connected through a VPN on this server, which ufw would block.")
    return doubts


# --- SSH -------------------------------------------------------------------------------------------

def parse_ssh(text: str) -> dict:
    """Settings that appear more than once, such as port, are joined with spaces."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if value:
            key = key.lower()
            found[key] = f"{found[key]} {value.strip()}" if key in found else value.strip()
    return found


def _session() -> list[str]:
    """Client address, client port, server address and server port of the SSH connection in use.
    sudo removes SSH_CONNECTION, so this also looks at the programs that started this one."""
    pid = "self"
    while pid not in ("0", "1"):
        for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
            if item.startswith(b"SSH_CONNECTION="):
                return item.decode(errors="replace").partition("=")[2].split()
        pid = re.search(r"^PPid:\s*(\d+)", _text(Path(f"/proc/{pid}/status")), re.MULTILINE)[1]
    return []


def parse_sign_in(log: str, client: str, port: str) -> tuple[str, str] | None:
    """The user and key fingerprint of this connection, or None if it was not made with a key."""
    found = re.findall(rf"^Accepted (\S+) for (\S+) from {re.escape(client)} port {port} ssh2"
                       r"(?:: \S+ (SHA256:\S+))?(.*)$", log, re.MULTILINE)
    # Text after the fingerprint means a certificate, which may expire.
    if not found or found[-1][0] != "publickey" or not found[-1][2] or found[-1][3].strip():
        return None
    return found[-1][1], found[-1][2]


def has_key(text: str, fingerprint: str) -> bool:
    """A key with options in front does not count: they can limit it to one address or command, or
    give it an end date. Cloud images do this to root's key."""
    for blob in re.findall(r"^[ \t]*(?:ssh|ecdsa|sk)-\S+[ \t]+([\w+/]+=*)", text, re.MULTILINE):
        try:
            digest = hashlib.sha256(base64.b64decode(blob)).digest()
        except ValueError:
            continue
        if "SHA256:" + base64.b64encode(digest).decode().rstrip("=") == fingerprint:
            return True
    return False


def _key_user(session: list[str], ssh: dict) -> str | None:
    """Who is signed in right now with a key that will still work next time. A key file alone proves
    nothing: the key may be the hosting company's, or one the owner has lost."""
    log = _read("journalctl", "-q", "-o", "cat", "-t", "sshd", "-t", "sshd-session",
                "--since=-7d", "-g", "^Accepted ")
    signed_in = parse_sign_in(log, session[0], session[1])
    if not signed_in:
        return None
    user, fingerprint = signed_in
    home = os.path.expanduser(f"~{user}")
    for name in ssh["authorizedkeysfile"].split():
        path = Path(home, name.replace("%h", home).replace("%u", user))
        if path.is_file() and has_key(_text(path), fingerprint):
            return user
    return None


def _has_match() -> bool:
    paths = [Path("/etc/ssh/sshd_config"), *Path("/etc/ssh/sshd_config.d").glob("*.conf")]
    return any(re.search(r"^\s*match\b", _text(p), re.IGNORECASE | re.MULTILINE) for p in paths)


# --- Accounts, tasks and apps ----------------------------------------------------------------------

def parse_uid0(text: str) -> list[str]:
    rows = (line.split(":") for line in text.splitlines())
    return [r[0] for r in rows if len(r) > 2 and r[2] == "0" and r[0] != "root"]


def read_sudoers(path: Path, depth: int = 0) -> str:
    """The rules, with the files they include."""
    if depth > 9:
        raise OSError("too many included files")
    text = _text(path)
    for folder, name in re.findall(r'^\s*[@#]include(dir)?[ \t]+"?([^"\n]+?)"?[ \t]*$', text,
                                   re.MULTILINE):
        target = path.parent / name
        if not folder:
            text += "\n" + read_sudoers(target, depth + 1)
        elif target.is_dir():
            for item in sorted(target.iterdir()):
                # sudo skips these names too, so a backup file has no effect.
                if item.is_file() and "." not in item.name and not item.name.endswith("~"):
                    text += "\n" + read_sudoers(item, depth + 1)
    return text


def parse_nopasswd(text: str) -> list[str]:
    text = re.sub(r"\\\n", " ", text)
    lines = [re.sub(r"#(?!\d).*", "", line).strip() for line in text.splitlines()]
    aliases: dict[str, list[str]] = {}
    for line in lines:
        if re.match(r"(User|Runas|Cmnd)_Alias\s", line):
            for name, members in re.findall(r"([A-Z][A-Z0-9_]*)\s*=\s*([^:=]+)(?=:|$)",
                                            line.split(None, 1)[1]):
                aliases[name] = [m.strip() for m in members.split(",")]

    def expand(names: str) -> set[str]:
        found, waiting = set(), [n.strip() for n in names.split(",")]
        while waiting:
            name = waiting.pop()
            if name not in found:
                found.add(name)
                waiting += aliases.get(name, [])
        return {n for n in found if n not in aliases}

    found, no_password = set(), set()
    for line in lines:
        default = re.match(r"Defaults(?::(\S+))?\s.*!authenticate", line)
        if default:
            no_password |= expand(default[1] or "ALL")
    for line in lines:
        rule = re.match(r"((?:\\.|[^\s,=])+(?:\s*,\s*(?:\\.|[^\s,=])+)*)\s+[^=]+=\s*(.+)", line)
        if not rule or re.match(r"Defaults|\w+_Alias\s", line):
            continue
        users = expand(rule[1])
        free, as_root = bool(no_password & (users | {"ALL"})), True
        for part in re.split(r",(?![^(]*\))", rule[2]):
            target = re.search(r"\(([^)]*)\)", part)
            if target:
                as_root = bool(expand(target[1].split(":")[0]) & {"ALL", "root", "#0"})
            for tag in re.findall(r"\b(NOPASSWD|PASSWD)\s*:", part):
                free = tag == "NOPASSWD"
            what = re.split(r"[\s:)]+", part.strip())[-1]
            if free and as_root and "/" not in part and "ALL" in expand(what):
                found |= users
    return sorted(found - {"root"})


def parse_root_apps(text: str, in_container=lambda pid: False) -> list[str]:
    found = set()
    for line in text.splitlines():
        words = line.split()
        if len(words) < 4 or words[1] != "root" or words[0] == str(os.getpid()):  # this scan itself
            continue
        program = os.path.basename(words[2])
        # The rest of the command can hold passwords, so only the script's name is kept.
        skip = "run" if program in ("bun", "deno") else None
        script = next((w for w in words[3:] if not w.startswith("-") and w != skip), "")
        if any(w in ("-c", "-e", "--eval") for w in words[3:5]):
            script = "(a command, not a file)"
        # Scripts under /usr belong to the system itself, apart from /usr/local.
        if re.match(r"(node|python|php|java|ruby|bun|deno)[\d.]*$", program) and script \
                and not re.match(r"/usr/(?!local/)", script) and not in_container(words[0]):
            found.add(f"{program} {script}")
    return sorted(found)


def _in_container(pid: str) -> bool:
    # Root inside a container does not have the run of the server.
    here, there = (attempt(os.readlink, f"/proc/{p}/ns/pid") for p in ("self", pid))
    return None not in (here, there) and here != there


def parse_apt(text: str) -> tuple[int, list[dict]]:
    apps, security = [], 0
    for line in text.splitlines():
        if "[" not in line:
            continue
        row = re.match(r"(\S+?)/(\S+) (\S+) \S+ \[upgradable from: (\S+)\]", line)
        if not row:
            raise ValueError("unknown apt output")
        fixes = "-security" in row[2]
        security += fixes
        # Ordinary Ubuntu updates reach servers in phases, so this one may be held back on purpose.
        if fixes or "-updates" not in row[2]:
            apps.append({"name": row[1], "id": row[1], "available": row[3], "installed": row[4]})
    return security, apps


def _apt() -> tuple[int, list[dict]]:
    # With old or missing package lists apt says nothing is waiting, which would look like good news.
    lists = Path("/var/lib/apt/lists").glob("*Release")
    if time.time() - max(p.stat().st_mtime for p in lists) > STALE:
        raise ValueError("the package lists are out of date")
    return parse_apt(_read("apt", "list", "--upgradable"))


def parse_auto_updates(text: str) -> bool:
    """Reads `apt-config dump`. Having unattended-upgrades installed does not mean it is on."""
    values = dict(re.findall(r'^APT::Periodic::(\S+) "(.*)";', text, re.MULTILINE))
    return values.get("Unattended-Upgrade", "0") not in ("", "0") and values.get("Enable") != "0"


def _writable(places: list[Path] | None = None) -> list[dict]:
    places = places or [*Path("/etc").glob("cron*"), Path("/etc/systemd/system"),
                        Path("/var/run/docker.sock")]
    # Links are followed, because the task runs whatever file is at the other end.
    paths = {Path(os.path.realpath(p)) for place in places
             for p in ([place, *place.rglob("*")] if place.is_dir() else [place])}
    found = []
    for path in sorted(paths):
        # Leaves out /dev/null, which anyone may write to: it is what a masked service links to.
        if path.is_file() or path.is_dir() or path.is_socket():
            mode = path.stat().st_mode & 0o777
            if mode & 0o002:
                found.append({"path": str(path), "mode": mode})
    return found


LOCKOUT_RISK = ("nix.ssh", "nix.ufw", "nix.ufw_port")


class LinuxHost(Host):
    kind, id, label = "linux", "this-server", "this server"

    def __init__(self, folder: str | None = None, server_fixes: bool = False):
        self.folder, self.server_fixes = folder, server_fixes

    def collect(self) -> dict:
        facts: dict = {"listening": attempt(lambda: parse_ss(_read("ss", "-H", "-tlnp")))}
        ports = [item["port"] for item in facts["listening"] or []]
        facts["ufw"], facts["allowed"] = attempt(_firewall, ports) or (None, [])
        facts["denied"] = []  # already taken into account; the practice server uses it
        # DHCP, time and network discovery answer on these without being a service.
        facts["udp"] = attempt(lambda: sorted({
            item["port"] for item in parse_ss(_read("ss", "-H", "-ulnp"))} - {68, 123, 546, 5353}))

        facts["ssh"] = attempt(lambda: parse_ssh(_read("sshd", "-T")))
        facts["ssh_match"] = attempt(_has_match) is not False  # not knowing counts as yes
        session = attempt(_session)
        facts["ssh_session"] = bool(session)
        # The connection in use matters most: it may not be on the port sshd reports.
        port = session[3] if session else (facts["ssh"] or {}).get("port", "")
        facts["ssh_port"] = int(port) if session is not None and port.isdigit() else None
        facts["firewall_doubts"] = None
        if session is not None and facts["udp"] is not None:
            facts["firewall_doubts"] = attempt(lambda: firewall_doubts(
                _read("ufw", "show", "added"), _text(Path("/etc/default/ufw")),
                session[0] if session else "", facts["udp"]))
        user = attempt(_key_user, session, facts["ssh"]) if session and facts["ssh"] else None
        facts["user_key"], facts["root_key"] = user not in (None, "root"), user == "root"

        facts["uid0"] = attempt(lambda: parse_uid0(_text(Path("/etc/passwd"))))
        facts["nopasswd"] = attempt(lambda: parse_nopasswd(read_sudoers(Path("/etc/sudoers"))))
        facts["writable"] = attempt(_writable)
        # One -o for each column: the short form means something else to Alpine's ps.
        facts["root_apps"] = attempt(lambda: parse_root_apps(
            _read("ps", "-e", "-o", "pid=", "-o", "user=", "-o", "args="), _in_container))
        facts["security_updates"], facts["apps"] = attempt(_apt) or (None, None)
        facts["auto_updates"] = attempt(lambda: parse_auto_updates(_read("apt-config", "dump")) and
                                        Path("/usr/bin/unattended-upgrade").exists())
        facts["skipped"] = []
        facts["secrets"] = (attempt(files.tokens, self.folder, facts["skipped"])
                            if self.folder else None)
        facts["server_fixes"] = self.server_fixes
        return facts

    def ready(self, action: dict) -> None:
        if os.geteuid() != 0:
            raise ActionError("Linux only allows this as root. Close this and start it again "
                              "with sudo.")


def check(facts: Facts, report: Report, intel) -> None:
    _check_ports(facts, report)
    _check_ssh(facts, report)
    add = report.findings.append
    for name in facts.get("uid0", "User accounts", []):
        add(Finding("nix.uid0", name, 4, "A second account has root's powers", name))
    for name in facts.get("nopasswd", "Sudo rules (run with sudo)", []):
        add(Finding("nix.sudo", name, 2, "A user has full control without a password", name))
    for item in facts.get("writable", "System task files", []):
        if item["mode"] & 0o002:
            socket = item["path"].endswith("docker.sock")
            args = {"path": item["path"], "mode": item["mode"] & ~0o002}
            allowed = ACTIONS["nix.mode"].valid(args)
            add(Finding("nix.docker_socket" if socket else "nix.writable", item["path"], 4,
                        "Every user can control Docker" if socket
                        else "Any user can edit a system task", item["path"],
                        {"kind": "nix.mode", "args": args} if allowed else None))
    for name in facts.get("root_apps", "Apps running as root", []):
        add(Finding("nix.root_app", name, 3, "An app is running as root", name))
    count = facts.get("security_updates", "Security updates (needs Debian or Ubuntu, and a recent "
                      "'sudo apt update')", 0)
    if count:
        add(Finding("updates", "", 3, f"Security updates waiting: {count}"))
    if not facts.get("auto_updates", "Automatic updates (only on Debian and Ubuntu)", True):
        add(Finding("nix.auto_updates", "", 2, "Automatic security updates are off"))
    find_apps(facts.facts.get("apps") or [], report, intel)
    find_secrets(facts, report)
    if facts.facts.get("server_fixes") is False:
        # A mistake here can lock the owner out of a machine they cannot reach, and these have only
        # been tested against recorded output. Steps are shown unless the owner asks for the fixes.
        report.findings[:] = [replace(f, action=None, warning="")
                              if f.action and f.action["kind"] in LOCKOUT_RISK else f
                              for f in report.findings]


def _check_ports(facts: Facts, report: Report) -> None:
    add, known = report.findings.append, facts.facts
    ufw = facts.get("ufw", "Firewall (run with sudo)", "unknown")
    if ufw == "other":
        report.unchecked.append("Firewall rules and open ports (a firewall other than ufw, or a "
                                "tool that blocks some traffic, is in use)")
    allowed, denied = known.get("allowed") or [], known.get("denied") or []
    ssh_port = known.get("ssh_port")
    exposed: dict[int, dict] = {}
    for item in facts.get("listening", "Open ports", []):
        port = item["port"]
        # Docker writes its own firewall rules, so its ports stay open whatever ufw says.
        if item["process"] == "docker-proxy":
            exposed[port] = item
        elif ufw in ("inactive", "missing") or (port in allowed and port not in denied):
            exposed.setdefault(port, item)
    # SSH can be set to any port, even one that usually belongs to something else.
    ssh_ports = {str(ssh_port), *(known.get("ssh") or {}).get("port", "").split()}
    risky = {p: i for p, i in exposed.items()
             if p in RISKY_PORTS and str(p) not in ssh_ports and i["process"] != "sshd"}
    for port, item in risky.items():
        label, _, severity = RISKY_PORTS[port]
        docker = item["process"] == "docker-proxy"
        fixable = ufw in ("active", "open") and not docker and (
            port not in REMOTE_CONTROL or bool(known.get("ssh_session")))
        add(Finding("nix.port", str(port), severity,
                    f"{label} is open to the internet (port {port})",
                    ("Opened by Docker, which goes around ufw. " if docker else
                     f"Opened by {item['process'] or 'an unknown program'}. ")
                    + "A firewall at your hosting company, or Docker rules of your own, could still "
                      "be blocking it; this check cannot see that.",
                    {"kind": "nix.ufw_port", "args": {"port": port, "on": True}} if fixable else None,
                    "Other machines that use this service will be cut off." if fixable else ""))
    if ufw not in ("inactive", "missing", "open"):
        return
    keep = sorted(p for p in exposed if p not in risky)
    doubts = known.get("firewall_doubts")
    by_hand = (f"First run: sudo ufw allow {ssh_port or 'YOUR-SSH-PORT'}/tcp. Do this before anything "
               "else, or you will be locked out. Allow the other ports you need the same way. ")
    if ufw == "open":
        add(Finding("nix.firewall", "", 3, "The firewall lets everything in by default",
                    by_hand + "Then run: sudo ufw default deny incoming"))
        return
    safe = ufw == "inactive" and ssh_ports <= {str(p) for p in keep} and doubts == []
    why = "" if ufw == "missing" else " ".join(doubts or []) or \
        "This server's SSH port or its ufw settings could not be confirmed."
    udp = ", ".join(map(str, known.get("udp") or []))
    add(Finding("nix.firewall", "", 3, "No firewall is running",
                "" if safe else f"{why} {by_hand}Then run: sudo ufw enable".strip(),
                {"kind": "nix.ufw", "args": {"on": True, "allow": keep}} if safe else None,
                f"These TCP ports stay open: {', '.join(map(str, keep))}. Everything else is blocked, "
                f"including UDP (in use now: {udp or 'none'}), and traffic this server passes on for "
                "other machines, such as a VPN. Keep this window open and test a new SSH connection "
                "before you close it." if safe else ""))


def _check_ssh(facts: Facts, report: Report) -> None:
    add, known = report.findings.append, facts.facts
    ssh = facts.get("ssh", "SSH settings (run with sudo)", {})
    if ssh and known.get("ssh_match"):
        report.unchecked.append("SSH rules for particular users (Match blocks)")
    root_login = ssh.get("permitrootlogin", "no")
    # "publickey,password" needs both, so a password alone is not a way in.
    alone = any(all(m.split(":")[0] in ("any", "password", "keyboard-interactive")
                    for m in group.split(","))
                for group in ssh.get("authenticationmethods", "any").split())
    passwords = alone and ssh.get("passwordauthentication", "no") == "yes"
    prompts = alone and ssh.get("kbdinteractiveauthentication", "no") == "yes" \
        and ssh.get("usepam", "no") == "yes"

    # user_key and root_key mean the owner is signed in with a working key at this moment.
    proven = known.get("user_key") or (
        known.get("root_key") and root_login in ("yes", "without-password", "prohibit-password"))
    usual = not known.get("ssh_match") and ssh.get("authenticationmethods", "any") == "any" \
        and ssh.get("pubkeyauthentication", "yes") == "yes"
    safe = proven and usual
    why = "" if safe else (
        "To make sure you are not locked out, this is only changed for you while you are signed in "
        "with your own SSH key. Set one up, sign in with it in a new window, then scan again."
        if usual else "Your SSH settings have special rules, so this has to be changed by hand. Keep "
        "this window open and test a new SSH connection before you close it.")
    warning = ("Anyone who signs in this way with a password will be locked out, so make sure you "
               "have a backup of your key. Keep this window open and test a new SSH connection "
               "before you close it.") if safe else ""

    def fix(setting: str, value: str) -> dict | None:
        return {"kind": "nix.ssh", "args": {"setting": setting, "value": value}} if safe else None

    if root_login == "yes" and (passwords or prompts):
        # Not "no": that would also cut off anyone, or any tool, that signs in as root with a key.
        add(Finding("nix.ssh_root", "", 4, "Root can sign in over SSH with a password", why,
                    fix("PermitRootLogin", "prohibit-password"), warning))
    if prompts:
        # Turning this off could also turn off one-time codes, so it is never done automatically.
        add(Finding("nix.ssh_password", "", 3,
                    "SSH accepts passwords" if passwords else "SSH may still accept passwords",
                    "KbdInteractiveAuthentication is on, which can ask for the same password. Unless "
                    "you use it for one-time codes, set it to no as well as PasswordAuthentication. "
                    "Sign in with an SSH key first, or you will be locked out."))
    elif passwords:
        add(Finding("nix.ssh_password", "", 3, "SSH accepts passwords", why,
                    fix("PasswordAuthentication", "no"), warning))
    if ssh.get("permitemptypasswords") == "yes" and (passwords or prompts):
        add(Finding("nix.ssh_empty", "", 4, "SSH accepts empty passwords", why,
                    fix("PermitEmptyPasswords", "no"), warning))
