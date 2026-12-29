"""Finds tokens in files. Reports where they are and what kind, never the token itself."""

import base64
import os
import re
import stat
from pathlib import Path

# Where each format comes from:
#   Discord bot token  docs.discord.com/developers/reference (the first part is the bot's ID in base64)
#   Discord webhook    parseWebhookURL in discord.js packages/discord.js/src/util/Util.js
#   GitHub             docs.github.com "About authentication to GitHub", and the changelog of
#                      2026-04-24: ghs_ tokens now hold dots and vary in length
#   AWS                docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
#   Anthropic          platform.claude.com/docs/en/get-api-key and manage-claude/admin-api-keys
#   OpenAI             publishes no format; this is the one scanners such as gitleaks agree on
TOKENS = {
    "Discord bot token": r"(?<![\w-])[MNO][\w-]{21,27}\.[\w-]{6}\.[\w-]{27,45}(?![\w-])",
    "Discord webhook":
        r"discord(?:app)?\.com(?:\\?/)api(?:\\?/v\d{1,2})?\\?/webhooks\\?/\d{17,20}\\?/[\w-]{60,}",
    "GitHub token": r"\b(?:gh[pour]_[A-Za-z\d]{36,}|ghs_[\w.-]{36,}|github_pat_\w{60,})",
    "AWS key": r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b",
    "AI service key": r"(?<![\w-])sk-(?:ant-[a-z]+\d\d-[\w-]{40,}|(?:proj|svcacct|admin)-[\w-]{40,}"
                      r"|or-v1-[a-f\d]{64}|[A-Za-z\d]{20}T3BlbkFJ[A-Za-z\d]{20})",
    # Needs some of the key after the header, so code that only looks for the header is left alone.
    "Private key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----(?:\\[rn]|[\s\"'+,])*"
                   r"(?:[A-Z][\w-]+: [^\n]*\s+)*[A-Za-z\d+/]{40,}",
    "Roblox login cookie": r"_\|WARNING:-DO-NOT-SHARE-THIS[^|\n]{0,200}\|_[\w.-]{100,}",
}
PATTERNS = {kind: re.compile(text) for kind, text in TOKENS.items()}
PLACEHOLDER = re.compile(r"example|your|xxxx|placeholder|123456|abcdef", re.IGNORECASE)
DOCS_BOT_ID = b"198622483471925248"  # the bot in the example token in Discord's own docs

SKIP = {"node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build", "AppData",
        "site-packages", ".tox", ".nox", ".yarn", ".next"}
TEXT = {".txt", ".md", ".json", ".jsonc", ".json5", ".yml", ".yaml", ".toml", ".ini", ".cfg",
        ".conf", ".env", ".py", ".pyw", ".ipynb", ".js", ".ts", ".mjs", ".cjs", ".mts", ".cts",
        ".jsx", ".tsx", ".html", ".htm", ".xml", ".properties", ".lua", ".luau", ".java", ".kt",
        ".cs", ".go", ".rs", ".php", ".rb", ".sh", ".ps1", ".bat", ".cmd", ".service", ".pem",
        ".key", ".csv", ".log", ".bak", ".old", ""}
MAX_SIZE = 5_000_000
MAX_FILES = 50_000


def _is_link(path: str) -> bool:
    info = os.lstat(path)
    # Python before 3.12 does not see a Windows junction as a link, and would go round in circles.
    return stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))


def secrets_name(name: str) -> bool:
    """.env, .env.local, prod.env and so on, but not .env.example or code such as next-env.ts."""
    name = name.lower()
    return bool(re.fullmatch(r".*\.env(\.[\w.-]+)?", name)) and not re.search(
        r"example|sample|template|dist|default|schema|vault|\.(?:[cm]?[jt]s|py|md)$", name)


def walk(folder: str, skipped: list | None = None):
    """Every text file. What could not be looked at goes in skipped, as {"path", "why"}."""
    def skip(path, why: str) -> None:
        if skipped is not None:
            skipped.append({"path": Path(os.path.relpath(path, folder)).as_posix(), "why": why})

    def linked(path: str) -> bool:
        try:
            if not _is_link(path):
                return False
            real = os.path.realpath(path)
            # A link back into the folder is not a gap: its target is checked where it really is.
            if os.path.commonpath([real, os.path.realpath(folder)]) != os.path.realpath(folder):
                skip(path, "a link to somewhere else")
        except (OSError, ValueError):  # ValueError is another drive on Windows
            skip(path, "could not be read")
        return True

    def failed(error: OSError) -> None:
        if error.filename == folder:
            raise error  # nothing at all was read
        skip(error.filename, "could not be read")

    count = 0
    for base, folders, names in os.walk(folder, onerror=failed):
        folders[:] = sorted(
            f for f in folders if f not in SKIP and not linked(os.path.join(base, f))
            and not os.path.exists(os.path.join(base, f, "pyvenv.cfg")))  # a venv by any name
        for name in sorted(names):
            path = Path(base, name)
            if (path.suffix.lower() not in TEXT and not name.startswith(".env")
                    and not secrets_name(name)) or linked(str(path)):
                continue
            count += 1
            if count > MAX_FILES:
                if skipped is None:
                    raise OSError("too many files")  # shown as not checked, not as clean
                skip(path, f"this and every later file: only {MAX_FILES:,} are checked")
                return
            yield path


def read(path: Path, skipped: list | None = None, folder: str = "") -> str:
    """The text with \\n line endings. If it cannot be read: no text, and a note in skipped."""
    why = "could not be read"
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            why = "not a normal file"  # opening a pipe would wait forever
        elif info.st_size > MAX_SIZE:
            why = f"bigger than {MAX_SIZE // 1_000_000} MB"
        else:
            data = path.read_bytes()
            # Windows PowerShell's > writes UTF-16, which a beginner's .env or config often is.
            text = (data.decode("utf-16", "replace") if data[:2] in (b"\xff\xfe", b"\xfe\xff")
                    else data.replace(b"\0", b"").decode("utf-8-sig", "replace"))
            return text.replace("\r\n", "\n").replace("\r", "\n")
    except OSError:
        pass
    if skipped is not None:
        skipped.append({"path": Path(os.path.relpath(path, folder)).as_posix(), "why": why})
    return ""


def _real(kind: str, value: str) -> bool:
    """False for made-up examples, which are not worth an alarm."""
    # Only the end is judged: the warning inside a Roblox cookie has "your" in it.
    if PLACEHOLDER.search(value[-60:]) or len(set(value[-30:])) < 8:
        return False
    if kind != "Discord bot token":
        return True
    first = value.split(".")[0]
    try:
        bot_id = base64.b64decode(first + "=" * (-len(first) % 4), altchars=b"-_", validate=True)
    except ValueError:
        return False
    return bot_id.isdigit() and 17 <= len(bot_id) <= 20 and bot_id != DOCS_BOT_ID


def find(text: str) -> list[tuple[str, int]]:
    """The kind and line number of each token, once per line."""
    found = {(kind, text.count("\n", 0, match.start()) + 1)
             for kind, pattern in PATTERNS.items() for match in pattern.finditer(text)
             if _real(kind, match[0])}
    return sorted(found, key=lambda item: (item[1], item[0]))


def tokens(folder: str, skipped: list | None = None) -> list[dict]:
    return [{"kind": kind, "path": str(path.relative_to(folder)), "line": line}
            for path in walk(folder, skipped) for kind, line in find(read(path, skipped, folder))]
