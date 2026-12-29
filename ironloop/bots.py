"""Discord bot projects: what to collect, and what counts as a weakness."""

import os
import re
import tempfile
from pathlib import Path

from . import files
from .actions import ActionError, command
from .checks import Facts, note_skipped, plain
from .hosts import Host, attempt
from .model import Finding, Report

JS = {".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx"}
PY = {".py", ".pyw"}
LONG_LINE = 5000  # only machine-made code has lines or files like this
LONG_CODE = 300_000
LONG_CALL = 2000


# --- Reading code ----------------------------------------------------------------------------------
# shortcut: patterns, not a real parser. Move to one if misses or false alarms become a problem.

JS_PART = re.compile(r"""//[^\n]*|/\*.*?(?:\*/|\Z)|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|[`{}/]""",
                     re.DOTALL)
JS_REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/")
JS_BEFORE_REGEX = re.compile(r"(?:^|[=(,:;!&|?{}\[]|\breturn)\s*$")
JS_TEMPLATE = re.compile(r"(?:\\.|\$(?!\{)|[^`\\$])*(?:\$\{|`|)", re.DOTALL)
PY_PART = re.compile(r"""\#[^\n]*|([rbuf]{0,2})(?:\"{3}(?:\\.|[^\\])*?(?:\"{3}|\Z)"""
                     r"""|'{3}(?:\\.|[^\\])*?(?:'{3}|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')""",
                     re.DOTALL | re.IGNORECASE)


def _js_parts(text: str) -> tuple[list, list]:
    notes, strings, at = [], [], 0
    braces = []  # for each ${ we are inside: how many { are open in it
    while found := JS_PART.search(text, at):
        part, (start, at) = found[0], found.span()
        if part[:2] in ("//", "/*"):
            notes.append((start, at))
        elif part[0] in "'\"":
            strings.append((start, at))
        elif part == "/":
            literal = JS_REGEX.match(text, start)
            if literal and JS_BEFORE_REGEX.search(text[max(0, start - 12):start]):
                at = literal.end()
                strings.append((start, at))
        elif part == "`" or part == "}" and braces and not braces[-1]:
            if part == "}":
                braces.pop()
            at = JS_TEMPLATE.match(text, at).end()
            strings.append((start, at))
            if text.endswith("${", start, at):
                braces.append(0)
        elif braces:
            braces[-1] += 1 if part == "{" else -1
    return notes, strings


def _py_parts(text: str) -> tuple[list, list]:
    notes, strings = [], []
    for found in PY_PART.finditer(text):
        start, end = found.span()
        if found[0][0] == "#":
            notes.append((start, end))
            continue
        for code in re.finditer(r"\{[^{}\n]*\}", found[0]) if "f" in found[1].lower() else ():
            strings.append((start, found.start() + code.start()))
            start = found.start() + code.end()
        strings.append((start, end))
    return notes, strings


def _blank(text: str, spans: list) -> str:
    """Replaces the spans with spaces, so every other character keeps its place and line."""
    pieces, last = [], 0
    for start, end in sorted(spans):
        pieces += [text[last:start], re.sub(r"[^\n]", " ", text[start:end])]
        last = end
    return "".join(pieces) + text[last:]


def _split(text: str, python: bool) -> tuple[str, str]:
    """The text without comments, and without comments or strings."""
    notes, strings = (_py_parts if python else _js_parts)(text)
    return _blank(text, notes), _blank(text, notes + strings)


BRACKET = re.compile(r"[()\[\]{},]")


def _args(code: str, start: int) -> tuple[list[str], int]:
    """The arguments of the call whose "(" is just before start, and where the call ends."""
    args, depth, last, stop = [], 0, start, min(len(code), start + LONG_CALL)
    for found in BRACKET.finditer(code, start, stop):
        if found[0] in "([{":
            depth += 1
        elif depth:
            depth -= found[0] != ","
        else:
            args.append(code[last:found.start()])
            last = found.end()
            if found[0] != ",":
                return args, last
    return [*args, code[last:stop]], stop


# --- Code that runs code ---------------------------------------------------------------------------

JS_LOADS = re.compile(
    r"(?:\b(?:const|let|var|import)\s+(?P<names>(?:(?!\b(?:const|let|var|import)\b)[^;=()'\"])+?)"
    r"\s*(?:=\s*(?:await\s+)?(?:require|import)\s*\(|\bfrom\b)|\b(?:require|import)\s*\(?)"
    r"\s*['\"](?:node:)?(?P<module>child_process|vm2?)['\"]")
JS_EVAL = r"(?<![.\w$])(?:eval|new\s+Function)\s*\("
PY_RUNS = re.compile(
    r"(?<![.\w])(?<!def )(?:eval|exec)\s*\(|\bos\.(?:system|popen)\s*\("
    r"|\b(?:getoutput|getstatusoutput|create_subprocess_shell)\s*\("
    r"|\b(?:c?[pP]ickle|dill|marshal)\.(?:loads?|Unpickler)\s*\("
    r"|\b(?P<shell>Popen|run|call|check_call|check_output)\s*\(")
SHELL = re.compile(r"\s*shell\s*=\s*(?!False|None)")
WORD = re.compile(r"(?<![.\w$])[A-Za-z_$][\w$]*")
CONSTANTS = {"True", "False", "None", "true", "false", "null", "undefined"}
MESSAGE = {"message", "msg", "interaction", "ctx"}
HANDLER = re.compile(r"(?:['\"](?:messageCreate|message|interactionCreate)['\"]"
                     r"|Events\.(?:MessageCreate|InteractionCreate))\s*,\s*(?:async\b\s*)?"
                     r"(?:function\b\s*\w*\s*)?\(?\s*([\w$]+)")
ASSIGN = re.compile(r"((?<![\w$])[\w$]+|[\[{][\w$\s,:.]*[\]}])(?:\s*:\s*[\w.]+)?"
                    r"\s*[+:]?=(?![=>])\s*([^\n;]*)")
OWNER = re.compile(r"\bis_owner\b|\bowner_?ids?\b"
                   r"|\b(?:author|user)\.id\s*[!=]=+(?!=|\s*(?:[\w.]+\.)?user\b)", re.IGNORECASE)


def _from_messages(shown: str, code: str, python: bool) -> set[str]:
    """Names in this file that may hold something a Discord user typed."""
    names = set(MESSAGE) if python else MESSAGE | {"args"} | set(HANDLER.findall(shown))
    for found in re.finditer(r"\bdef\s+\w+\s*\(", code) if python else ():
        given = {word[0] for arg in _args(code, found.end())[0] if (word := WORD.search(arg))}
        if given & MESSAGE:
            names |= given - {"self", "cls", "bot", "client"}
    for target, value in ASSIGN.findall(code):
        if names.intersection(WORD.findall(value)):
            names.update(WORD.findall(target))
    return names


def _js_runs(shown: str, code: str) -> tuple[re.Pattern, list[int]]:
    """What to look for in this file, and where it loads something that runs code or commands."""
    calls, loads = [JS_EVAL], []
    for found in JS_LOADS.finditer(shown):
        loads.append(found.start("module"))
        names = (found["names"] or "").strip()
        if names.startswith("type "):
            loads.pop()
        elif names.startswith("{"):
            for item in names.strip("{} \n").split(","):
                if words := re.findall(r"[\w$]+", item):
                    calls.append(rf"(?<![.\w$]){re.escape(words[-1])}\s*\(")
        elif names:
            name = re.escape(re.findall(r"[\w$]+", names)[-1])
            calls.append(rf"(?<![.\w$]){name}(?:\.(?!createContext|isContext)\w+)?\s*\(")
        else:
            calls.append(r"(?<=\))\s*\.(?:exec|spawn|fork|run)\w*\s*\(")
    if loads:
        for name, wrapped in re.findall(
                r"([\w$]+)\s*=\s*(?:[\w$]+\.)?promisify\s*\(\s*([\w$.]+)", code):
            if wrapped.split(".")[-1] in ("exec", "execFile"):
                calls.append(rf"(?<![.\w$]){re.escape(name)}\s*\(")
    return re.compile("|".join(calls)), loads


def runs_code(text: str, python: bool) -> list[tuple[int, bool, bool]]:
    """Where it runs code or commands: line, if a message could reach it, if owners are checked."""
    if not re.search(r"eval|exec|Function|child_process|\bvm2?\b|system|popen|shell|output|pickle"
                     r"|dill|marshal", text):
        return []
    shown, code = _split(text, python)
    pattern, loads = (PY_RUNS, []) if python else _js_runs(shown, code)
    typed, owner = _from_messages(shown, code, python), bool(OWNER.search(shown))
    found, used = {}, False
    for call in pattern.finditer(code):
        args, end = _args(code, call.end())
        if python:
            if call["shell"] and not any(SHELL.match(arg) for arg in args):
                continue
        elif re.match(r"\s*\{", code[end:end + 50]):
            continue  # a method that happens to have this name
        else:
            used = used or not re.match(r"eval|new\s", call[0])
        # Callbacks and option names say nothing about what is being run.
        what = " ".join(re.sub(r"\b\w+\s*(?:=(?!=)|:)", "", arg) for arg in args
                        if not re.search(r"=>|\bfunction\b|\blambda\b", arg))
        words = set(WORD.findall(what)) - CONSTANTS
        if words:  # otherwise it is fixed text, which nobody can change
            line = code.count("\n", 0, call.start()) + 1
            found[line] = found.get(line, False) or bool(words & typed)
    if loads and not used:
        found.setdefault(shown.count("\n", 0, loads[0]) + 1, False)
    return [(line, reach, owner) for line, reach in sorted(found.items())]


# --- Administrator ---------------------------------------------------------------------------------

ADMIN = 8
LINK = re.compile(r"[?&;]permissions=(\d{1,20})(?!\d)")
PY_ADMIN = re.compile(r"\bPermissions\.(?:all|advanced|elevated)\s*\(|\bPermissions\s*\("
                      r"|\.administrator\s*=\s*True\b")
# These set who may use a command, not what the bot may do.
PY_MEMBER = re.compile(r"default(?:_member)?_permissions\s*[=(]\s*(?:\w+\.)*$")
JS_ADMIN = re.compile(r"\b(?:generateInvite|roles\.create|setPermissions)\s*\(")


def _has_admin(number: str) -> bool:
    return bool(int(number, 0) & ADMIN)


def asks_admin(text: str, suffix: str) -> list[int]:
    """Lines where the bot asks for Administrator, not where it checks if a member has it."""
    spots = [m.start() for m in LINK.finditer(text) if _has_admin(m[1].lstrip("0") or "0")]
    if suffix in PY and re.search(r"[Pp]ermissions|administrator", text):
        code = _split(text, True)[1]
        for found in PY_ADMIN.finditer(code):
            if PY_MEMBER.search(code[max(0, found.start() - 60):found.start()]):
                continue
            args = _args(code, found.end())[0] if found[0].rstrip().endswith("s(") else None
            if args is None or any(
                    re.fullmatch(r"\s*administrator\s*=\s*True\s*", arg)
                    or (n := re.fullmatch(r"\s*(?:permissions\s*=\s*)?([1-9]\d*|0[xb][\da-f]+)\s*",
                                          arg, re.IGNORECASE)) and _has_admin(n[1]) for arg in args):
                spots.append(found.start())
    elif suffix in JS and re.search(r"generateInvite|roles\.create|setPermissions", text):
        shown, code = _split(text, False)
        for found in JS_ADMIN.finditer(code):
            asked = shown[found.end():_args(code, found.end())[1]]
            number = re.search(r"\bpermissions\s*:\s*[\[\s'\"]*(\d+)", asked)
            if re.search(r"\badministrator\b", asked, re.IGNORECASE) or (
                    number and _has_admin(number[1].lstrip("0") or "0")):
                spots.append(found.start())
    return sorted({text.count("\n", 0, spot) + 1 for spot in spots})


# --- Packages --------------------------------------------------------------------------------------

JS_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
            "bun.lockb", "deno.lock")
PY_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml")


def _fixed(need: str) -> bool:
    """If one line of requirements.txt always installs the same thing."""
    need = re.split(r"\s#|;", need)[0].strip()
    return need.startswith((".", "/")) or bool(
        re.search(r"===?\s*[^\s*]+$|@[\da-f]{40}\b|#sha256=", need))


def loose_packages(name: str, text: str) -> bool | None:
    """If this file leaves versions open, so it needs a lock file. None if it is not a package list."""
    if name == "package.json":
        return bool(re.search(r'"(?:optionalD|d)ependencies"\s*:\s*\{\s*"', text))
    if re.fullmatch(r"requirements.*\.txt", name):
        needs = [x.strip() for x in text.replace("\\\n", " ").splitlines()]
        return not all(_fixed(re.sub(r"\s--hash.*", "", x)) for x in needs
                       if x and not x.startswith(("#", "-")))
    if name == "pyproject.toml":
        listed = re.search(r"""^dependencies\s*=\s*\[((?:[^\]"'#]|"[^"]*"|'[^']*'|#[^\n]*)*)""",
                           text, re.MULTILINE)
        needs = re.findall(r""""([^"]*)"|'([^']*)'""", listed[1]) if listed else []
        if not needs and "[tool.poetry.dependencies]" not in text:
            return None  # only settings for tools, or a bot with no packages
        return not needs or not all(_fixed(a or b) for a, b in needs)
    if name == "Pipfile":
        return True
    return None


# --- The project -----------------------------------------------------------------------------------

# Git reads the scanned repo's own settings, and some of those name programs to run. The commands used
# here never touch filters or external diffs, and this turns off the rest: the file watcher, hooks,
# signature checks, and fetching missing parts of the repo.
GIT = ["git", "--no-pager", "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
       "-c", "log.showSignature=false", "-c", "log.showRoot=true"]
GIT_ENV = {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none", "GIT_OPTIONAL_LOCKS": "0",
           "GIT_TERMINAL_PROMPT": "0"}


def _git(folder: Path, *args: str) -> list[str]:
    """Names from a Git command that was given -z."""
    out = command([*GIT, "-C", str(folder), *args], env=os.environ | GIT_ENV)
    return [x for x in out.split("\0") if x]


class BotHost(Host):
    kind = "bot"

    def __init__(self, folder: str):
        self.folder = str(Path(folder).resolve())
        self.id, self.label = f"bot-{self.folder}", Path(self.folder).name

    def _read(self) -> dict:
        """Reads every file once."""
        root, skipped = Path(self.folder), []
        seen = {"skipped": skipped, "tokens": [], "admin": [], "runs_code": [], "env": {},
                "plain": set(), "folders": {root}, "packages": {}}
        for path in files.walk(self.folder, skipped):
            name, suffix = path.relative_to(root).as_posix(), path.suffix.lower()
            seen["folders"].add(path.parent)
            text = files.read(path, skipped, self.folder)
            tokens = files.find(text)
            if files.secrets_name(path.name):
                # .env.test and the like often hold only plain settings.
                if path.name.lower() == ".env" or tokens or SECRET.search(text):
                    seen["env"][name] = path
                elif text:
                    seen["plain"].add(name)
            else:
                seen["tokens"] += [{"kind": k, "path": name, "line": n} for k, n in tokens]
            is_code = suffix in JS | PY and not path.name.endswith(".d.ts")
            if is_code and (len(text) > LONG_CODE or max(map(len, text.split("\n"))) > LONG_LINE):
                skipped.append({"path": name, "why": "very long or squashed code, checked only for "
                                                     "tokens and invite links"})
                is_code, suffix = False, ""
            seen["admin"] += [{"path": name, "line": n} for n in asks_admin(text, suffix)]
            if (loose := loose_packages(path.name, text)) is not None:
                seen["packages"][path] = loose
            if is_code:
                seen["runs_code"] += [
                    {"path": name, "line": line, "reach": reach, "owner": owner}
                    for line, reach, owner in runs_code(text, suffix in PY)]
        return seen

    def _repo(self, folder: Path) -> Path | None:
        return next((x for x in (folder, *folder.parents) if (x / ".git").exists()), None)

    def _in_git(self, folders: set[Path], names: set[str]) -> dict[str, dict]:
        """What Git knows about these files, and about every secrets file it holds or ever held."""
        root, known = Path(self.folder), {}
        for repo in {self._repo(folder) for folder in folders}:
            base = repo if repo and root in repo.parents else root
            prefix = base.relative_to(root)
            mine = [Path(name).relative_to(prefix).as_posix() for name in sorted(names)
                    if self._repo((root / name).parent) == repo]
            literal = [f":(literal){name}" for name in mine]
            if repo:
                if _git(base, "rev-parse", "--is-shallow-repository")[0].strip() == "true":
                    raise ActionError("only part of the history is here")
                tracked = set(_git(base, "ls-files", "-z", "--", "*.env*", *literal))
                past = set(_git(base, "log", "--all", "-m", "--format=", "--name-only",
                                "--no-renames", "--relative", "-z", "--", "*.env*", *literal))
                ignored = self._ignored(base, literal)
            else:
                tracked, past = set(), set()
                # Git needs a repo to read .gitignore, so it is lent an empty one from outside.
                with tempfile.TemporaryDirectory() as empty:
                    command([*GIT, "init", "-q", empty])
                    ignored = self._ignored(base, literal, f"--git-dir={Path(empty, '.git')}",
                                            f"--work-tree={base}")
            for name in {*mine, *(x for x in tracked | past
                                  if files.secrets_name(x.rsplit("/", 1)[-1]))}:
                known[(prefix / name).as_posix()] = {
                    "git": bool(repo), "ignored": name in ignored, "tracked": name in tracked,
                    "past": name in past, "same_repo": repo == self._repo(root)}
        return known

    @staticmethod
    def _ignored(base: Path, literal: list[str], *where: str) -> set[str]:
        return {name for at in range(0, len(literal), 100) for name in _git(
            base, *where, "ls-files", "-o", "-i", "--exclude-standard", "-z", "--",
            *literal[at:at + 100])}

    def _fixable(self, name: str, same_repo: bool) -> bool:
        """If adding .env to the main .gitignore would make Git ignore this file."""
        rules = Path(self.folder, ".gitignore")
        if Path(name).name != ".env" or not same_repo or rules.is_symlink():
            return False
        try:
            if rules.exists():
                rules.read_bytes().decode()  # Git cannot read UTF-16, and the fix leaves such files alone
        except (OSError, ValueError):
            return False
        between = [Path(self.folder, folder, ".gitignore") for folder in Path(name).parents
                   if folder != Path(".")]
        # A rule in a folder nearer the file wins, and one with ! can bring the file back.
        return not any(re.search(r"^!", files.read(x), re.MULTILINE) for x in between if x.exists())

    def _loose(self, packages: dict[Path, bool]) -> list[str]:
        if not packages:
            raise OSError("no package list")
        root, loose = Path(self.folder), []
        for path, is_loose in packages.items():
            locks = JS_LOCKS if path.name == "package.json" else PY_LOCKS
            top = self._repo(path.parent) or root
            # In a repo with several projects, one lock file at the top covers them all.
            places = [x for x in (path.parent, *path.parent.parents) if x == top or top in x.parents]
            if is_loose and not any((x / lock).exists() for x in places for lock in locks):
                loose.append(path.relative_to(root).as_posix())
        return loose

    def collect(self) -> dict:
        if not Path(self.folder).is_dir():
            raise ActionError(f"{self.folder} is not a folder")
        seen = attempt(self._read)
        facts = dict.fromkeys(("tokens", "env_files", "admin", "runs_code", "pinned"))
        facts["folder"] = self.folder
        if seen is None:
            return facts
        facts |= {key: seen[key] for key in ("tokens", "admin", "runs_code", "skipped")}
        facts["loose"] = attempt(self._loose, seen["packages"])
        facts["pinned"] = None if facts["loose"] is None else not facts["loose"]
        known = attempt(
            self._in_git, seen["folders"],
            {*seen["env"], *(item["path"] for item in seen["tokens"])})
        if known is not None:
            # A token in a file that Git ignores, and always has, is as well kept as one in .env.
            facts["tokens"] = [x for x in seen["tokens"] if not (g := known[x["path"]])["ignored"]
                               or g["tracked"] or g["past"]]
            facts["env_files"] = attempt(lambda: [
                {"path": name, **git, "here": name in seen["env"],
                 "fix": self._fixable(name, git["same_repo"])}
                for name, git in sorted(known.items())
                if files.secrets_name(name.rsplit("/", 1)[-1])
                and name not in seen["plain"]])
        return facts


# A setting whose name says it is secret, with a value that is not just a stand-in.
SECRET = re.compile(r"^[ \t]*(?:export[ \t]+)?\w{0,60}"
                    r"(?:TOKEN|SECRET|KEY|PASS|PWD|WEBHOOK|MONGO|DATABASE_URL)\w*"
                    r"[ \t]*=[ \t]*[\"']?(?!\$|encrypted:|\S*(?:your|example|changeme|xxx))"
                    r"[^\s\"'#<]{8,}",
                    re.IGNORECASE | re.MULTILINE)


def check(facts: Facts, report: Report, _intel) -> None:
    add = report.findings.append

    def key(item: dict) -> str:
        return f"{plain(item['path'])}:{item['line']}"

    def where(item: dict) -> str:
        return f"{plain(item['path'])}, line {item['line']}"

    for item in facts.get("tokens", "Tokens in the code", []):
        add(Finding("bot.token", f"{key(item)}:{item['kind']}", 4,
                    f"{item['kind']} written in the code", where(item)))
    for item in facts.get("env_files", "Secrets files in Git (needs Git, its full history, and to be "
                          "run by the user who owns the folder)", []):
        path = plain(item["path"])
        if item["tracked"]:
            add(Finding("bot.env_tracked", path, 4, "Your secrets file is saved in Git", path))
            continue
        if item.get("past"):
            add(Finding("bot.env_tracked", path, 4, "Your secrets file is still in Git's history",
                        f"{path} was removed from Git, but older versions of the repo still have it. "
                        "New tokens are the cure: once you have made them, you can ignore this."))
        if item.get("here", True) and not item["ignored"]:
            in_git = item.get("git", True)
            add(Finding("bot.env_ignored", path, 3 if in_git else 2,
                        "Git is not ignoring your secrets file",
                        path if in_git else f"{path}. This folder is not in Git yet, so this matters "
                        "when you put it there.",
                        {"kind": "bot.gitignore", "args": {"folder": facts.facts["folder"],
                                                           "on": True}}
                        if item.get("fix", True) else None))
    for item in facts.get("admin", "Bot permissions", []):
        add(Finding("bot.admin", key(item), 3, "The bot asks for Administrator", where(item)))
    for item in facts.get("runs_code", "Risky code", []):
        if item.get("reach", True):
            owner = item.get("owner", False)
            add(Finding("bot.runs_code", key(item), 3 if owner else 4,
                        "A message could make the bot run code or commands",
                        where(item) + (". This file checks who the owner is: make sure that check "
                                       "covers this line." if owner else "")))
        else:
            add(Finding("bot.runs_code", key(item), 2, "The bot can run code or system commands",
                        where(item) + ". Nothing from a message was seen going into it."))
    if not facts.get("pinned", "Package versions", True):
        add(Finding("bot.packages", "", 1, "Package versions are not fixed",
                    ", ".join(map(plain, facts.facts.get("loose") or []))))
    note_skipped(facts, report)
