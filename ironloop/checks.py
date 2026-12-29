"""What red looks for. Each check is a pure function of facts that a host collected."""

import re

from .model import Check, Finding, Report

# port: (what it is, severity on a home network, severity on a public server)
RISKY_PORTS = {
    21: ("FTP file transfer", 2, 3), 23: ("Telnet", 4, 4), 135: ("Windows RPC", 1, 3),
    139: ("old Windows file sharing", 2, 4), 445: ("Windows file sharing", 2, 4),
    2375: ("Docker control", 4, 4), 3306: ("MySQL database", 3, 4),
    3389: ("Remote Desktop", 3, 4), 5432: ("PostgreSQL database", 3, 4),
    5900: ("VNC remote control", 3, 4), 5985: ("Windows remote management", 3, 4),
    6379: ("Redis database", 3, 4), 9200: ("Elasticsearch database", 3, 4),
    11211: ("Memcached", 3, 4), 11434: ("Ollama AI server", 2, 4),
    27017: ("MongoDB database", 3, 4),
}

# winget ID or apt package prefix: (name to show, KEV vendor, KEV product prefix)
KNOWN_APPS = {
    "7zip.7zip": ("7-Zip", "7-Zip", "7-Zip"),
    "Adobe.Acrobat": ("Adobe Acrobat", "Adobe", "Acrobat"),
    "Git.Git": ("Git", "Git", "Git"),
    "Google.Chrome": ("Google Chrome", "Google", "Chrom"),
    "Microsoft.Edge": ("Microsoft Edge", "Google", "Chromium"),
    "Microsoft.EdgeWebView2Runtime": ("Edge WebView2", "Google", "Chromium"),
    "Microsoft.Office": ("Microsoft Office", "Microsoft", "Office"),
    "Mozilla.Firefox": ("Firefox", "Mozilla", "Firefox"),
    "Mozilla.Thunderbird": ("Thunderbird", "Mozilla", "Thunderbird"),
    "Notepad++.Notepad++": ("Notepad++", "Notepad++", "Notepad++"),
    "RARLab.WinRAR": ("WinRAR", "RARLAB", "WinRAR"),
    "apache2": ("Apache", "Apache", "HTTP Server"),
    "linux-image": ("the Linux kernel", "Linux", "Kernel"),
    "php": ("PHP", "PHP", "PHP"),
    "redis": ("Redis", "Redis", "Redis"),
    "sudo": ("sudo", "Sudo", "Sudo"),
}

CATALOGUE: dict[str, Check] = {
    "win.port": Check(
        "Open port", "Other devices on your network can connect to this program, so a flaw or weak "
        "password in it becomes a way in.",
        "Close the program if you do not use it.",
        "outside", "code", "Attack a program that accepts connections"),
    "win.firewall": Check(
        "Firewall off", "The firewall stops other devices reaching programs that were never meant "
        "to be reached.", "Turn it on in Windows Security > Firewall & network protection.",
        "outside", "code", "Reach programs the firewall should hide"),
    "win.smb1": Check(
        "Old file sharing (SMB1)", "SMB1 is the version WannaCry spread through. Almost nothing "
        "needs it now.", "Turn off SMB 1.0 in Windows Features.",
        "outside", "admin", "Break in through the old SMB1 file sharing"),
    "win.rdp": Check(
        "Remote Desktop on", "Anyone who can reach this PC can try passwords until one works.",
        "Turn it off in Settings > System > Remote Desktop.",
        "outside", "code", "Guess the Remote Desktop password"),
    "win.guest": Check(
        "Guest account on", "The guest account lets someone in without a password.",
        "Turn off the Guest account.", "outside", "code", "Use the guest account"),
    "win.share": Check(
        "Folder shared with everyone", "Any device on your network may be able to open this folder.",
        "Right-click the folder > Properties > Sharing.",
        "outside", "data", "Open the folder shared with everyone"),
    "win.antivirus": Check(
        "No antivirus running", "Known malware would run without being stopped.",
        "Turn on real-time protection in Windows Security > Virus & threat protection.",
        "outside", "code", "Run known malware, because nothing stops it"),
    "win.uac": Check(
        "Admin prompts off", "Any program you run gets full control without asking.",
        "Search for 'UAC' in Start, move the slider up and restart.",
        "code", "admin", "Take full control without a prompt"),
    "win.autologon": Check(
        "Password stored for automatic sign-in", "Your Windows password is saved as plain text, "
        "where any program can read it.",
        "Turn off automatic sign-in with Microsoft's free Autologon tool, then change the password.",
        "code", "admin", "Read the saved Windows password"),
    "win.service_path": Check(
        "Unquoted service path", "Windows may run a different program planted along this path, with "
        "full control.", "Put quotes around the program's path in the service settings.",
        "code", "admin", "Plant a program along the unquoted path"),
    "win.service_writable": Check(
        "Service program anyone can replace", "Any program you run could swap this file for its own, "
        "and Windows would run it with full control.",
        "Reinstall the program into C:\\Program Files.",
        "code", "admin", "Replace a service's program file"),
    "win.startup": Check(
        "Starts from a temporary folder", "Real programs rarely start from Temp or Downloads. "
        "Malware often does.", "If you do not recognise it, turn it off in Task Manager > Startup "
        "apps and scan the file.",
        "code", "accounts", "Stay running from a temporary folder"),
    "updates": Check(
        "Updates overdue", "Attackers study each update to learn what it fixed, then look for "
        "machines without it.", "Install the waiting system updates.",
        "outside", "code", "Use a flaw that an update already fixed"),
    "app": Check(
        "App out of date", "Attackers have used flaws in this app before. This check knows it is out "
        "of date, not whether your exact version has one of those flaws.",
        "Update the app.", "outside", "code", "Send a file or page that attacks an outdated app"),
    "app.other": Check(
        "Other apps out of date", "Old versions collect known flaws over time.",
        "On Windows, run: winget upgrade"),
    "secret": Check(
        "Password or token in a file", "Anything that can read your files can use this to get into "
        "that account.", "Create a new token on the service's website, delete the old one, and keep "
        "the new one in a password manager.",
        "code", "accounts", "Read tokens left in files"),
    "nix.port": Check(
        "Private service open to the internet", "Bots scan the whole internet for this port all day.",
        "Make the service listen on 127.0.0.1 only. For Docker, publish it as 127.0.0.1:PORT:PORT.",
        "outside", "code", "Connect to a service that should be private"),
    "nix.firewall": Check(
        "No firewall", "Every service you start is open to the internet, including ones you forget.",
        "Install ufw (sudo apt install ufw). Allow your SSH port first (sudo ufw allow 22/tcp, or your "
        "own port), and only then run: sudo ufw enable",
        "outside", "code", "Reach services a firewall should hide"),
    "nix.ssh_root": Check(
        "Root can sign in with a password", "Every attacker already knows the username 'root', so "
        "only the password is left to guess.",
        "Set up an SSH key, sign in with it in a second window, then set PermitRootLogin to "
        "prohibit-password.",
        "outside", "admin", "Guess the root password"),
    "nix.ssh_password": Check(
        "SSH accepts passwords", "Passwords can be guessed. SSH keys practically cannot.",
        "Set up an SSH key, sign in with it in a second window, then set PasswordAuthentication to no.",
        "outside", "code", "Guess an SSH password"),
    "nix.ssh_empty": Check(
        "SSH accepts empty passwords", "An account with no password is open to anyone.",
        "Set PermitEmptyPasswords to no.", "outside", "code", "Sign in with no password"),
    "nix.uid0": Check(
        "Hidden second root account", "This account has full control under another name, which is a "
        "common way for an attacker to stay in.",
        "If you did not create it, treat the server as already broken into.",
        "outside", "admin", "Use the second root account"),
    "nix.sudo": Check(
        "Full control without a password", "Anything running as this user can take over the server.",
        "Remove NOPASSWD: ALL from the sudo rules, using visudo. Many VPS providers add it.",
        "code", "admin", "Use sudo without a password"),
    "nix.docker_socket": Check(
        "Docker open to every user", "Anyone who can use Docker's socket can take over the server.",
        "Set the socket's permissions back to 660.",
        "code", "admin", "Take over through Docker"),
    "nix.writable": Check(
        "System task anyone can edit", "This file runs with full control, and any user can change "
        "what it does.", "Take away write access for other users.",
        "code", "admin", "Edit a task that runs as root"),
    "nix.root_app": Check(
        "App running as root", "If this app has a flaw, the attacker gets the whole server.",
        "Run it as its own user, for example with User= in its systemd service.",
        "code", "admin", "Take over an app that runs as root"),
    "nix.auto_updates": Check(
        "Automatic updates off", "Security fixes wait until you remember them.",
        "sudo apt install unattended-upgrades"),
    "bot.token": Check(
        "Token written in the code", "Anyone who sees this file controls that account. For a public "
        "repo, that takes minutes.", "Make a new token (for a bot: Discord Developer Portal > Bot > "
        "Reset Token), then load it from a .env file. Deleting the line is not enough: Git keeps "
        "the old version.",
        "outside", "bot", "Copy the token out of the code"),
    "bot.env_tracked": Check(
        "Secrets file saved in Git", "Everyone who can see the repo can see your secrets, even after "
        "you delete the file.", "Make new tokens: the old ones stay readable in Git's history. If the "
        "file is still in Git, also run: git rm --cached FILE",
        "outside", "bot", "Read the secrets file from Git"),
    "bot.env_ignored": Check(
        "Secrets file not ignored by Git", "One 'git add .' would publish your tokens.",
        "Add the file's name to .gitignore.", "outside", "bot", "Wait for the secrets file to be published"),
    "bot.admin": Check(
        "Bot asks for Administrator", "If the bot is taken over, so is every server it is in.",
        "Ask only for the permissions the bot uses.",
        "bot", "data", "Use the bot's Administrator permission in every server"),
    "bot.runs_code": Check(
        "Bot can run code or commands", "If a message can ever reach this line, anyone in the server "
        "could run code on your machine.",
        "Remove it, or make sure only your own user ID can reach it.",
        "outside", "code", "Send a message the bot runs as code"),
    "bot.packages": Check(
        "Package versions not fixed", "The next install could quietly pull in a bad version.",
        "Commit a lock file, or pin versions with ==."),
}


class Facts:
    """Reads facts, and records the ones that could not be collected."""

    def __init__(self, facts: dict, report: Report):
        self.facts, self.report = facts, report

    def get(self, name: str, label: str, default):
        value = self.facts.get(name)
        if value is None:
            if label not in self.report.unchecked:
                self.report.unchecked.append(label)
            return default
        return value


def run(kind: str, facts: dict, intel=None) -> Report:
    from . import bots, linux, windows  # here because those modules import this one

    report = Report()
    {"windows": windows, "linux": linux, "bot": bots}[kind].check(Facts(facts, report), report, intel)
    report.findings.sort(key=lambda f: (-f.severity, f.id))
    return report


# --- Shared ----------------------------------------------------------------------------------------

def find_apps(apps: list[dict], report: Report, intel) -> None:
    if apps and not intel:
        report.unchecked.append("Which outdated apps attackers have used")
    others = []
    for app in apps:
        known = next((v for k, v in KNOWN_APPS.items() if re.match(re.escape(k) + r"(?![A-Za-z])", app["id"])), None)
        record = intel.product(known[1], known[2]) if known and intel else None
        if not record:
            others.append(app)
            continue
        # A flaw listed long ago was probably fixed in the version already installed, so only a new
        # one is urgent. Neither list says which versions are affected.
        new, count = record["new"], record["count"]
        report.findings.append(Finding(
            "app", app["id"], 3 if new else 2, f"{known[0]} is out of date, and attackers have used "
            f"{'a newly reported flaw in it' if new else 'older flaws in it'}",
            f"{app['installed']} is installed, {app['available']} is available. CISA lists "
            f"{count} {'flaw' if count == 1 else 'flaws'} used in real attacks, the latest added "
            f"{record['latest']}. " + (
                "Highest chance of one being used in the next 30 days (EPSS): "
                f"{min(record['epss'], 0.99):.0%}." if new else
                "If you have updated since then, you probably have the fix for it."),
            boost=record["epss"] if new else 0.0))
    if others:
        names = ", ".join(app["name"] for app in others)
        report.findings.append(Finding(
            "app.other", "", 1, f"Other apps out of date: {len(others)}", names))


def plain(path: str) -> str:
    """File names can hold characters that move the cursor or reverse the text."""
    return "".join(c if c.isprintable() else "?" for c in path)


def note_skipped(facts: Facts, report: Report) -> None:
    if skipped := facts.facts.get("skipped"):
        names = "; ".join(f"{plain(x['path'])}: {x['why']}" for x in skipped[:5])
        more = f"; and {len(skipped) - 5} more" if len(skipped) > 5 else ""
        report.unchecked.append(f"Some files ({names}{more})")


def find_secrets(facts: Facts, report: Report) -> None:
    note_skipped(facts, report)
    for item in facts.get("secrets", "Passwords in files (choose a folder with --folder)", []):
        report.findings.append(Finding(
            "secret", f"{plain(item['path'])}:{item['line']}", 3, f"{item['kind']} left in a file",
            f"{plain(item['path'])}, line {item['line']}"))
