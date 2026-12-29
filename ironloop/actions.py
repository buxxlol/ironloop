"""Every change ironloop can make. Nothing outside ACTIONS can ever be run.

Values reach PowerShell through environment variables and Linux tools as separate arguments, so a
strange file, share or service name is never read as part of a command.
"""

import os
import re
import shutil
import stat
import subprocess
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

SSH_SETTINGS = ("PermitRootLogin", "PasswordAuthentication", "PermitEmptyPasswords")
SSH_FILE = Path("/etc/ssh/sshd_config.d/00-ironloop.conf")
NAME = r"/(?!\.{1,2}(?:/|$))[^/]+"  # one step down a path, never "." or ".."
MODE_PATHS = re.compile(rf"/etc/cron[^/]*(?:{NAME})?|/etc/systemd/system(?:{NAME})?"
                        r"|(?:/var)?/run/docker\.sock", re.DOTALL)
MARK = "ironloop"  # the comment on every ufw rule made here, so undo never touches the owner's own

# Without this, Windows runs a "powershell.exe" or "git.exe" left in the current folder, such as a
# bot project someone else wrote, instead of the real one.
os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"


class ActionError(Exception):
    pass


class Unchanged(ActionError):
    """The change was refused or fully put back, so there is nothing to undo."""


@dataclass(frozen=True)
class Action:
    valid: Callable[[dict], bool]
    run: Callable[[dict], None]
    pretend: Callable[[dict, dict], None]  # the same change on a practice machine's facts
    inverse: Callable[[dict, dict], dict]  # args that undo it, worked out before it runs
    proof: tuple[str, ...] = ()  # facts the retest must be able to read before it counts as closed


def powershell(script: str, timeout: int = 60, **values) -> str:
    env = os.environ | {f"IRONLOOP_{k.upper()}": str(v) for k, v in values.items()}
    return command(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         # Only Windows' own modules, so one planted in the user's Documents never runs as admin.
         "$ErrorActionPreference='Stop'; $env:PSModulePath=\"$PSHOME\\Modules\"; "
         "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
        timeout, env,
    )


def command(args: list[str], timeout: int = 60, env: dict | None = None) -> str:
    # English output, because the answers are read by code.
    env = {**(env or os.environ), "LC_ALL": "C.UTF-8", "LANGUAGE": "C"}
    try:
        done = subprocess.run(args, capture_output=True, timeout=timeout, env=env,
                              encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise ActionError(f"{args[0]} could not run: {error}") from error
    if done.returncode != 0:
        lines = (done.stderr or done.stdout).strip().splitlines()
        raise ActionError(lines[0] if lines else f"{args[0]} failed")
    return done.stdout


def _port(args: dict) -> bool:
    return type(args.get("port")) is int and 0 < args["port"] < 65536


def _flag(args: dict, name: str = "on") -> bool:
    return type(args.get(name)) is bool


def _flip(args: dict, _facts: dict) -> dict:
    return args | {"on": not args["on"]}


# --- Windows ---------------------------------------------------------------------------------------

def _run_block_port(args: dict) -> None:
    name = f"Ironloop block TCP {args['port']}"
    if args["on"]:
        powershell("New-NetFirewallRule -DisplayName $env:IRONLOOP_NAME -Direction Inbound "
                   "-Action Block -Protocol TCP -LocalPort $env:IRONLOOP_PORT | Out-Null",
                   name=name, port=args["port"])
    else:
        # Finding no rule is fine: a crash may have come before it was made.
        powershell("Get-NetFirewallRule | Where-Object DisplayName -eq $env:IRONLOOP_NAME | "
                   "Remove-NetFirewallRule", name=name)


def _pretend_block_port(facts: dict, args: dict) -> None:
    rule = {"name": f"Ironloop block TCP {args['port']}", "allow": False, "ports": str(args["port"]),
            "app": "", "profiles": 0x7FFFFFFF}
    if args["on"]:
        facts["rules"].append(rule)
    else:
        facts["rules"].remove(rule)


def _run_firewall(args: dict) -> None:
    powershell("Set-NetFirewallProfile -Name $env:IRONLOOP_PROFILE -Enabled $env:IRONLOOP_ON",
               profile=args["profile"], on=args["on"])


def _run_smb1(args: dict) -> None:
    powershell("Set-SmbServerConfiguration -EnableSMB1Protocol ($env:IRONLOOP_ON -eq 'True') -Force",
               on=args["on"])


def _run_rdp(args: dict) -> None:
    powershell("Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
               "fDenyTSConnections ([int]($env:IRONLOOP_ON -ne 'True'))", on=args["on"])


def _run_guest(args: dict) -> None:
    powershell("$u = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' }; "
               "if ($env:IRONLOOP_ON -eq 'True') { $u | Enable-LocalUser } "
               "else { $u | Disable-LocalUser }", on=args["on"])


# S-1-1-0 is Everyone. Its name changes with the Windows language, so it is looked up.
_EVERYONE = ("$who = ([Security.Principal.SecurityIdentifier]'S-1-1-0')"
             ".Translate([Security.Principal.NTAccount]).Value; ")


def _run_share(args: dict) -> None:
    if args["on"]:
        powershell(_EVERYONE + "Grant-SmbShareAccess -Name $env:IRONLOOP_SHARE -AccountName $who "
                   "-AccessRight $env:IRONLOOP_ACCESS -Force | Out-Null",
                   share=args["name"], access=args["access"])
    else:
        powershell(_EVERYONE + "Revoke-SmbShareAccess -Name $env:IRONLOOP_SHARE -AccountName $who "
                   "-Force | Out-Null", share=args["name"])


def _pretend_share(facts: dict, args: dict) -> None:
    for share in facts["shares"]:
        if share["name"] == args["name"]:
            share["everyone"] = args["access"] if args["on"] else ""


def _run_service_path(args: dict) -> None:
    # Refuses if the value is not what the scan saw, and keeps the registry value's type.
    powershell("$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("
               "'SYSTEM\\CurrentControlSet\\Services\\' + $env:IRONLOOP_SERVICE, $true); "
               "if (-not $k) { throw 'service not found' }; "
               "$old = $k.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames'); "
               "if ($old -ceq $env:IRONLOOP_NEW) { exit }; "
               "if ($old -cne $env:IRONLOOP_OLD) { throw 'the service changed since the scan' }; "
               "$k.SetValue('ImagePath', $env:IRONLOOP_NEW, $k.GetValueKind('ImagePath'))",
               service=args["name"], old=args["old"], new=args["new"])


def _valid_service_path(args: dict) -> bool:
    name, old, new = (args.get(k) for k in ("name", "old", "new"))
    if not all(isinstance(v, str) and v for v in (name, old, new)) or "\\" in name:
        return False
    # Only adding or removing the pair of quotes is allowed, never pointing at another program.
    return _quoted(old) == new or _quoted(new) == old


def _quoted(path: str) -> str | None:
    match = UNQUOTED.fullmatch(path)
    # In "C:\A b.exe tools\c.exe" either one could be the program, and a wrong guess stops the service.
    if not match or re.match(r'\s+[^\s"/-][^":]*\\[^":]*\.exe', match[2], re.IGNORECASE):
        return None
    return f'"{match[1]}"{match[2]}'


def _pretend_service_path(facts: dict, args: dict) -> None:
    for service in facts["services"]:
        if service["name"] == args["name"]:
            service["path"] = args["new"]


# --- Linux -----------------------------------------------------------------------------------------

def _reload_ssh() -> None:
    try:
        command(["systemctl", "reload", "ssh"])
    except ActionError:
        command(["systemctl", "reload", "sshd"])


def _run_ssh(args: dict) -> None:
    before = SSH_FILE.read_text(encoding="utf-8") if SSH_FILE.exists() else None
    lines = [x for x in (before or "").splitlines() if x.split(" ")[0] != args["setting"]]
    if args["value"]:
        lines.append(f"{args['setting']} {args['value']}")
    reloading = False
    try:
        write_file(SSH_FILE, "\n".join(lines) + "\n" if lines else None)
        command(["sshd", "-t"])  # never reload a configuration that would not start again
        if args["value"]:
            _check_ssh(args["setting"], args["value"])
        reloading = True
        _reload_ssh()
    except (ActionError, OSError) as error:
        write_file(SSH_FILE, before)
        if reloading:
            with suppress(ActionError):
                _reload_ssh()
        raise Unchanged(str(error)) from error


def _check_ssh(setting: str, value: str) -> None:
    active = command(["sshd", "-T"]).lower().splitlines()
    # sshd reports "prohibit-password" by its older name.
    names = {value, "without-password"} if value == "prohibit-password" else {value}
    if not any(f"{setting.lower()} {name}" in active for name in names):
        raise ActionError("another SSH setting overrides this one, so nothing was changed")
    if setting == "PermitEmptyPasswords":
        return
    # The other two leave only SSH keys, so keys have to work or the owner is locked out.
    files = next((x.split()[1:] for x in active if x.startswith("authorizedkeysfile ")), [])
    if "pubkeyauthentication yes" not in active or not any(
            x.endswith(".ssh/authorized_keys") for x in files):
        raise ActionError("SSH keys do not work on this server yet, so this would lock you out. "
                          "Nothing was changed")


def _ssh_ports() -> list[int]:
    if not shutil.which("sshd"):
        return []
    rows = [x.lower().split() for x in command(["sshd", "-T"]).splitlines()]
    return [int(x[1]) for x in rows if x[:1] == ["port"]]


def write_file(path: Path, text: str | None) -> None:
    """Replace a file in one step, so a crash leaves the old one or the new one, never half of it."""
    if text is None:
        path.unlink(missing_ok=True)
        return
    partial = path.with_name(path.name + ".part")
    partial.unlink(missing_ok=True)
    try:
        with partial.open("x", encoding="utf-8", newline="") as file:  # "x" never follows a link
            file.write(text)
            file.flush()
            os.fsync(file.fileno())
        if path.exists():
            shutil.copymode(path, partial)
        if hasattr(os, "geteuid") and os.geteuid() == 0:  # a user's file must stay theirs
            owner = (path if path.exists() else path.parent).stat()
            os.chown(partial, owner.st_uid, owner.st_gid)
        os.replace(partial, path)
    finally:
        partial.unlink(missing_ok=True)


def _ufw_rules() -> dict[str, tuple[str, str]]:
    """The simple rules, such as "allow 22/tcp", as {"22/tcp": ("allow", comment)}."""
    rows = (re.fullmatch(r"ufw ((?:allow|limit|deny|reject)(?: log(?:-all)?)?) (\S+)"
                         r"(?: comment '(.*)')?", line.strip())
            for line in command(["ufw", "show", "added"]).splitlines())
    return {row[2]: (row[1], row[3] or "") for row in rows if row}


def _run_ufw(args: dict) -> None:
    if args["on"]:
        added = command(["ufw", "show", "added"])
        for line in added.splitlines():
            port = re.match(r"ufw (?:deny|reject) (\d+)(?:/\w+)?(?: comment '|$)", line)
            if re.match("ufw (deny|reject) (?!out )", line) and (
                    not port or int(port[1]) in args["allow"]):
                raise Unchanged("ufw has a rule that could cut you off once it is on. Read the rules "
                                "with: sudo ufw show added")
        if set(_ssh_ports()) - set(args["allow"]):
            raise Unchanged("this would block SSH, so nothing was changed")
        rules = _ufw_rules()
        # Allowed before the firewall starts, so the SSH session in use is never cut off.
        for port in args["allow"]:
            if f"{port}/tcp" not in rules:
                command(["ufw", "allow", f"{port}/tcp", "comment", MARK])
        command(["ufw", "--force", "enable"])
    else:
        command(["ufw", "--force", "disable"])
        rules = _ufw_rules()
        for port in args["allow"]:
            if rules.get(f"{port}/tcp") == ("allow", MARK):
                command(["ufw", "delete", "allow", f"{port}/tcp"])


def _run_ufw_port(args: dict) -> None:
    target = f"{args['port']}/tcp"
    verb, comment = _ufw_rules().get(target, ("", ""))
    if not args["on"]:
        replaced = re.fullmatch(rf"{MARK} was ([a-z -]+): (.*)", comment)
        if replaced:
            command(["ufw", *replaced[1].split(), target,
                     *(["comment", replaced[2]] if replaced[2] else [])])
        elif comment == MARK:
            command(["ufw", "delete", "deny", target])
        return
    if args["port"] in _ssh_ports():
        raise Unchanged("SSH uses that port, so blocking it would lock you out")
    if verb.startswith(("deny", "reject")):
        raise Unchanged("ufw already blocks this port, but another rule lets it through. Read them "
                        "with: sudo ufw status numbered")
    if verb:
        # ufw will not insert a "deny" beside an "allow" for the same port, so it is swapped in place.
        command(["ufw", "deny", target, "comment", f"{MARK} was {verb}: {comment}"])
        return
    # ufw uses the first rule that matches, so this has to go above any "allow", for IPv6 too.
    command(["ufw", "prepend", "deny", target, "comment", MARK])


def _pretend_ufw_port(facts: dict, args: dict) -> None:
    (facts["denied"].append if args["on"] else facts["denied"].remove)(args["port"])


def _run_mode(args: dict) -> None:
    # Holding the file open means nobody can swap it for a link between the check and the change.
    handle = os.open(args["path"], os.O_PATH | os.O_NOFOLLOW)
    try:
        mode = os.fstat(handle).st_mode
        if stat.S_ISLNK(mode):
            raise Unchanged("refusing to change a symbolic link")
        os.chmod(f"/proc/self/fd/{handle}", mode & 0o7000 | args["mode"])
    finally:
        os.close(handle)


def _valid_mode(args: dict) -> bool:
    path, mode = args.get("path"), args.get("mode")
    if not isinstance(path, str) or type(mode) is not int or not 0 <= mode <= 0o777:
        return False
    return MODE_PATHS.fullmatch(path) is not None


def _pretend_mode(facts: dict, args: dict) -> None:
    for item in facts["writable"]:
        if item["path"] == args["path"]:
            item["mode"] = args["mode"]


def _old_mode(args: dict, facts: dict) -> dict:
    return args | {"mode": next(x["mode"] for x in facts["writable"] if x["path"] == args["path"])}


# --- Discord bots ----------------------------------------------------------------------------------

def _run_gitignore(args: dict) -> None:
    path = Path(args["folder"], ".gitignore")
    if path.is_symlink():
        raise Unchanged("refusing to change a symbolic link")
    lines = _read(path).splitlines(keepends=True)
    if args["on"]:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(".env\n")
    else:
        # Takes out only the line that was added, so later edits to the file survive.
        index = next((n for n in reversed(range(len(lines))) if lines[n].strip() == ".env"), None)
        if index is None:
            return
        del lines[index]
        if args["was"] == "no newline" and lines and index == len(lines):
            lines[-1] = lines[-1].removesuffix("\n")
    write_file(path, "".join(lines) or (None if args.get("was") == "missing" else ""))


def _read(path: Path) -> str:
    if not path.exists():
        return ""
    try:
        with path.open(encoding="utf-8", newline="") as file:
            return file.read()
    except ValueError as error:
        raise Unchanged(f"{path.name} is not saved as UTF-8 text, so it was left alone") from error


def _pretend_gitignore(facts: dict, args: dict) -> None:
    for item in facts["env_files"]:
        item["ignored"] = args["on"]


def _valid_gitignore(args: dict) -> bool:
    return (_flag(args) and isinstance(args.get("folder"), str)
            and (args["on"] or args.get("was") in ("missing", "no newline", "")))


def _undo_gitignore(args: dict, _facts: dict) -> dict:
    """Notes how the file was, so that undo leaves exactly the same bytes."""
    path = Path(args["folder"], ".gitignore")
    before = path.read_bytes() if path.exists() else None
    was = "missing" if before is None else "no newline" if before and before[-1:] != b"\n" else ""
    return args | {"on": False, "was": was}


ON_OFF = {"valid": _flag, "inverse": _flip}


def _valid_share(args: dict) -> bool:
    # A real share name cannot hold wildcards, but "*" from an edited undo list would mean every share.
    name = args.get("name")
    return (isinstance(name, str) and re.fullmatch(r'[^*?\[\]"/\\]+', name) is not None
            and _flag(args) and args.get("access") in ("Full", "Change", "Read"))


def _set(name: str) -> Callable[[dict, dict], None]:
    return lambda facts, args: facts.__setitem__(name, args["on"])


ACTIONS: dict[str, Action] = {
    "win.block_port": Action(lambda a: _port(a) and _flag(a), _run_block_port, _pretend_block_port,
                             _flip, ("firewall", "rules", "listening")),
    "win.firewall": Action(lambda a: a.get("profile") in ("Domain", "Private", "Public") and _flag(a),
                           _run_firewall,
                           lambda f, a: f["firewall"].__setitem__(a["profile"], a["on"]), _flip,
                           ("firewall",)),
    "win.smb1": Action(run=_run_smb1, pretend=_set("smb1"), proof=("smb1",), **ON_OFF),
    "win.rdp": Action(run=_run_rdp, pretend=_set("rdp"), proof=("rdp",), **ON_OFF),
    "win.guest": Action(run=_run_guest, pretend=_set("guest"), proof=("guest",), **ON_OFF),
    "win.share": Action(_valid_share, _run_share, _pretend_share, _flip, ("shares",)),
    "win.service_path": Action(_valid_service_path, _run_service_path, _pretend_service_path,
                               lambda a, _f: a | {"old": a["new"], "new": a["old"]}, ("services",)),
    "nix.ssh": Action(lambda a: a.get("setting") in SSH_SETTINGS
                      and a.get("value") in ("no", "prohibit-password", None),
                      _run_ssh,
                      lambda f, a: f["ssh"].__setitem__(a["setting"].lower(), a["value"] or "yes"),
                      lambda a, _f: a | {"value": None}, ("ssh",)),
    "nix.ufw": Action(lambda a: _flag(a) and isinstance(a.get("allow"), list)
                      and all(_port({"port": p}) for p in a["allow"]),
                      _run_ufw, lambda f, a: f.__setitem__("ufw", "active" if a["on"] else "inactive"),
                      _flip, ("ufw",)),
    "nix.ufw_port": Action(lambda a: _port(a) and _flag(a), _run_ufw_port, _pretend_ufw_port, _flip,
                           ("ufw", "listening")),
    "nix.mode": Action(_valid_mode, _run_mode, _pretend_mode, _old_mode, ("writable",)),
    "bot.gitignore": Action(_valid_gitignore, _run_gitignore, _pretend_gitignore, _undo_gitignore,
                            ("env_files",)),
}


def lookup(action: dict) -> Action:
    kind, args = (action.get("kind"), action.get("args")) if isinstance(action, dict) else (None, None)
    spec = ACTIONS.get(kind) if isinstance(kind, str) else None
    if spec is None or not isinstance(args, dict) or not spec.valid(args):
        raise Unchanged("that change is not on the approved list")
    return spec


def undo_for(action: dict, facts: dict) -> dict:
    return {"kind": action["kind"], "args": lookup(action).inverse(action["args"], facts)}


# The program and its options. The program ends at the first ".exe" with a space or nothing after it.
UNQUOTED = re.compile(r'([^"\s][^"]*?\.exe)(?=\s|$)(.*)', re.IGNORECASE)
