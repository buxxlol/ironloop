"""Made-up machines, full of holes, for demos and tests."""

from .hosts import PracticeHost
from datetime import date, timedelta

from .intel import Intel

LAST_WEEK = (date.today() - timedelta(7)).isoformat()
INTEL = Intel([
    {"vendor": "RARLAB", "product": "WinRAR", "cve": "practice-1", "added": LAST_WEEK, "epss": 0.93},
    {"vendor": "Redis", "product": "Redis", "cve": "practice-2", "added": LAST_WEEK, "epss": 0.71},
])

WINDOWS = {
    "active": 2,
    "firewall": {"Domain": True, "Private": True, "Public": False},
    "rules": [
        {"name": "Database", "allow": True, "ports": "3306", "app": "", "profiles": 7},
        {"name": "Sharing", "allow": True, "ports": "445", "app": "System", "profiles": 2},
    ],
    "listening": [
        {"port": 3306, "process": "mysqld", "exe": "C:\\mysql\\mysqld.exe"},
        {"port": 445, "process": "System", "exe": None},
        {"port": 5432, "process": "postgres", "exe": "C:\\pg\\postgres.exe"},  # firewall hides it
    ],
    "smb1": True, "rdp": True, "nla": False, "guest": True, "antivirus": True, "uac": True,
    "autologon": True, "update_days": 97,
    "shares": [{"name": "Homework", "everyone": "Full"}],
    "services": [
        {"name": "PrinterHelper", "path": "C:\\Program Files\\Printer Helper\\help.exe -run",
         "writable": False},
        {"name": "GameUpdater", "path": '"C:\\Games\\updater.exe"', "writable": True},
    ],
    "startup": [{"name": "svch0st", "command": "C:\\Users\\you\\AppData\\Local\\Temp\\svch0st.exe"}],
    "apps": [
        {"name": "WinRAR", "id": "RARLab.WinRAR", "installed": "6.02", "available": "7.13"},
        {"name": "Paint Thing", "id": "Some.Paint", "installed": "1.0", "available": "1.1"},
    ],
    "secrets": [{"kind": "GitHub token", "path": "notes.txt", "line": 4}],
}

LINUX = {
    "listening": [
        {"port": 22, "process": "sshd"}, {"port": 443, "process": "nginx"},
        {"port": 6379, "process": "redis-server"}, {"port": 3306, "process": "docker-proxy"},
    ],
    "ufw": "active", "allowed": [22, 443, 6379], "denied": [],
    "ssh": {"permitrootlogin": "yes", "passwordauthentication": "yes", "permitemptypasswords": "yes"},
    "ssh_port": 22, "user_key": True, "root_key": False,
    "uid0": ["backup2"], "nopasswd": ["deploy"],
    "writable": [{"path": "/etc/cron.d/backup", "mode": 0o666},
                 {"path": "/var/run/docker.sock", "mode": 0o666}],
    "root_apps": ["node /srv/bot/index.js"],
    "security_updates": 12, "auto_updates": False,
    "apps": [{"name": "redis-server", "id": "redis-server", "installed": "7.0", "available": "7.4"}],
    "secrets": [{"kind": "Private key", "path": "backup/id_rsa", "line": 1}],
}

BOT = {
    "folder": "practice-bot",
    "tokens": [{"kind": "Discord bot token", "path": "index.js", "line": 7}],
    "env_files": [{"path": ".env", "ignored": False, "tracked": False}],
    "admin": [{"path": "README.md", "line": 12}],
    "runs_code": [{"path": "commands/eval.js", "line": 9}],
    "pinned": False,
}


def hosts() -> list[PracticeHost]:
    return [PracticeHost("windows", WINDOWS), PracticeHost("linux", LINUX), PracticeHost("bot", BOT)]
