import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ironloop import actions, bots, checks
from ironloop.bots import BotHost, asks_admin, loose_packages
from tests.test_files import bot_token, webhook

NO_CONFIG = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


class Project(unittest.TestCase):
    """A bot project in a temporary folder. Nothing outside it is read or changed."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.folder, True)
        patch = mock.patch.dict(os.environ, NO_CONFIG)  # not this PC's own Git settings
        patch.start()
        self.addCleanup(patch.stop)

    def put(self, name: str, content: str | bytes = "") -> Path:
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def git(self, *args: str, where: str = ".", data: str | None = None) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false",
             "-c", "commit.gpgsign=false", "-C", str(self.folder / where), *args],
            check=True, capture_output=True, input=data and data.encode()).stdout.decode().strip()

    def commit(self, *names: str) -> None:
        self.git("add", "-f", "-A", *names)
        self.git("commit", "-q", "-m", "x")

    def scan(self, folder: str = ".") -> checks.Report:
        self.facts = BotHost(str(self.folder / folder)).collect()
        return checks.run("bot", self.facts)

    def ids(self, folder: str = ".") -> set[str]:
        return {f.id for f in self.scan(folder).findings}


class Env(Project):
    def test_ignored_env_is_fine_and_so_is_the_example(self):
        self.git("init", "-q")
        self.put(".gitignore", ".env\n")
        self.put(".env", f"DISCORD_TOKEN={bot_token()}\n")
        self.put(".env.example", "DISCORD_TOKEN=your-token-here\n")
        self.commit(".gitignore", ".env.example")
        self.assertEqual(self.ids(), set())

    def test_a_real_token_in_the_example_is_found(self):
        self.put(".env.example", f"DISCORD_TOKEN={bot_token()}\n")
        self.assertEqual(self.ids(), {"bot.token:.env.example:1:Discord bot token"})

    def test_other_env_files_and_subfolders(self):
        for with_git in (False, True):
            if with_git:
                self.git("init", "-q")
            self.put(".gitignore", "/.env\n")
            for name in (".env", ".env.local", ".env.production", "apps/bot/.env"):
                self.put(name, f"TOKEN={bot_token()}\n")
            self.put(".env.test", "PORT=3000\nTOKEN=your-token-here\n")
            findings = {f.key: f for f in self.scan().findings}
            self.assertEqual(set(findings), {".env.local", ".env.production", "apps/bot/.env"})
            # Adding .env to .gitignore does nothing for the first two.
            self.assertEqual({k for k, f in findings.items() if f.action}, {"apps/bot/.env"})
            self.assertEqual({f.severity for f in findings.values()}, {3 if with_git else 2})

    def test_rules_that_let_the_file_back_in(self):
        self.git("init", "-q")
        self.put(".gitignore", ".env\n!.env\n")
        self.put(".env", "A=1")
        self.assertEqual(self.ids(), {"bot.env_ignored:.env"})
        self.put(".gitignore", "logs/\napps/*/.env\n")
        self.put("apps/bot/.env", "A=1")
        self.assertEqual(self.ids(), {"bot.env_ignored:.env"})
        self.put(".gitignore", ".env\n")
        self.put("apps/bot/.gitignore", "!.env\n")
        report = self.scan()
        self.assertEqual([(f.key, f.action) for f in report.findings], [("apps/bot/.env", None)])

    def test_env_in_git(self):
        self.git("init", "-q")
        self.put(".gitignore", ".env\n")
        self.put("bot/.env", "A=1")
        self.commit()
        self.assertEqual(self.ids(), {"bot.env_tracked:bot/.env"})
        (self.folder / "bot/.env").unlink()  # gone from the disk, not from Git
        self.assertEqual(self.ids(), {"bot.env_tracked:bot/.env"})

    def test_env_removed_from_git_is_still_in_its_history(self):
        self.git("init", "-q")
        self.put(".env", "A=1")
        self.commit()
        self.git("rm", "-q", "--cached", ".env")
        self.put(".gitignore", ".env\n")
        self.commit(".gitignore")
        report = self.scan()
        self.assertEqual([f.id for f in report.findings], ["bot.env_tracked:.env"])
        self.assertIn("history", report.findings[0].title)
        self.assertEqual(report.unchecked, ["Package versions"])

    def test_env_only_ever_on_another_branch(self):
        self.git("init", "-q", "-b", "main")
        self.put("a.txt", "a")
        self.commit()
        self.git("checkout", "-q", "--orphan", "old")
        self.git("config", "log.showRoot", "false")  # would hide a branch's first commit
        self.put("sub/.env", "A=1")
        self.commit()
        self.git("checkout", "-q", "main")
        self.assertEqual(self.ids(), {"bot.env_tracked:sub/.env"})

    def test_part_of_a_history_is_not_called_clean(self):
        self.git("init", "-q", "full")
        self.put("full/.env", "A=1")
        self.git("add", ".env", where="full")
        self.git("commit", "-qm", "x", where="full")
        self.git("rm", "-q", ".env", where="full")
        self.git("commit", "-qm", "x", where="full")
        self.git("clone", "-q", "--depth", "1", (self.folder / "full").as_uri(), "copy")
        report = self.scan("copy")
        self.assertIsNone(self.facts["env_files"])
        self.assertTrue(any("Secrets files" in x for x in report.unchecked))

    def test_git_failing_is_not_called_clean(self):
        self.git("init", "-q")
        self.put(".env", "A=1")
        self.put("a.js", f'login("{bot_token()}")')
        with mock.patch.object(bots, "command", side_effect=actions.ActionError("dubious ownership")):
            report = self.scan()
        self.assertEqual([f.check for f in report.findings], ["bot.token"])
        self.assertTrue(any("Secrets files" in x for x in report.unchecked))

    def test_monorepo_and_nested_repo(self):
        self.git("init", "-q")
        self.put(".gitignore", "bots/*/.env\n")
        self.put("bots/one/.env", "A=1")
        self.put("bots/one/package.json", '{"dependencies": {"discord.js": "^14"}}')
        self.put("package-lock.json", "{}")
        self.assertEqual(self.ids("bots/one"), set())  # both answers are in the folder above
        self.put("bots/two/.env", "A=1")
        self.git("init", "-q", "bots/two")
        report = self.scan()  # the outer .gitignore has no say in the inner repo
        self.assertEqual([(f.key, f.action) for f in report.findings], [("bots/two/.env", None)])

    def test_config_json(self):
        config = json.dumps({"token": bot_token(), "guild": "1"}, indent=1)
        self.git("init", "-q")
        self.put("config.json", config)
        self.assertEqual(self.ids(), {"bot.token:config.json:2:Discord bot token"})
        self.put(".gitignore", "config.json\n")
        self.assertEqual(self.ids(), set())  # as well kept as a .env file
        self.commit("config.json")
        self.git("rm", "-q", "--cached", "config.json")
        self.git("commit", "-qm", "x")
        self.assertEqual(self.ids(), {"bot.token:config.json:2:Discord bot token"})

    def test_odd_names(self):
        self.git("init", "-q")
        for name in ("-n/.env", "b [x] ünï/.env", ":(top)/.env" if os.name != "nt" else "$(x)/.env"):
            self.put(name, "A=1")
        self.assertEqual(len(self.ids()), 3)
        self.put(".gitignore", ".env")
        self.assertEqual(self.ids(), set())

    def test_names_cannot_play_tricks_on_the_terminal(self):
        facts = {"tokens": [{"kind": "AWS key", "path": "a\x1b[2J\u202egpj.js", "line": 1}]}
        finding = checks.run("bot", facts | {"folder": "x"}).findings[0]
        self.assertTrue((finding.id + finding.detail).isprintable())


class Fix(Project):
    def fixes(self) -> list[dict]:
        return [f.action for f in self.scan().findings if f.action]

    def test_the_fix_closes_every_finding_it_is_offered_for(self):
        for before in (None, "", "logs\n", "logs\r\n", "logs", "logs\r\nx", ".env\n!.env\n"):
            for with_git in (False, True) if before in (None, "logs") else (False,):
                with self.subTest(before=before, with_git=with_git):
                    if with_git:
                        self.git("init", "-q")
                    self.put(".env", "A=1")
                    self.put("apps/bot/.env", "A=1")
                    if before is not None:
                        self.put(".gitignore", before)
                    offered = self.fixes()
                    self.assertEqual(len(offered), 2)
                    BotHost(str(self.folder)).apply(offered[0])
                    self.assertEqual(self.ids(), set())
                    shutil.rmtree(self.folder / ".git", True)
                    (self.folder / ".gitignore").unlink()

    def test_not_offered_where_it_cannot_work(self):
        self.put(".env", "A=1")
        for rules in ("logs\r\n".encode("utf-16"), b"caf\xe9\n"):
            self.put(".gitignore", rules)
            self.assertEqual((len(self.scan().findings), self.fixes()), (1, []))

    def test_undo_puts_back_the_same_bytes(self):
        self.put(".env", "A=1")
        path = self.folder / ".gitignore"
        for before in (None, b"", b"logs", b"logs\n", b"logs\r\n", b"logs\r\nx", b"\n"):
            with self.subTest(before):
                path.unlink(missing_ok=True)
                if before is not None:
                    path.write_bytes(before)
                fix = self.fixes()[0]
                undo = actions.undo_for(fix, self.facts)
                BotHost(str(self.folder)).apply(fix)
                self.assertEqual(self.ids(), set())
                BotHost(str(self.folder)).apply(undo)
                self.assertEqual(path.read_bytes() if path.exists() else None, before)


class HostileRepo(Project):
    def test_nothing_named_in_the_repos_settings_is_run(self):
        self.git("init", "-q")
        self.put(".env", "A=1")
        self.put(".gitattributes", "* diff=evil filter=evil\n")
        self.commit()
        self.put(".env", "A=2")
        # A commit that claims to be signed, so that log.showSignature would call gpg.program.
        text = self.git("cat-file", "commit", "HEAD")
        head, body = text.split("\n\n", 1)
        signed = head + "\ngpgsig -----BEGIN PGP " + "SIGNATURE-----\n x\n -----END PGP " \
            "SIGNATURE-----\n\n" + body + "\n"
        self.git("update-ref", "HEAD",
                 self.git("hash-object", "-t", "commit", "-w", "--stdin", data=signed))
        ran = self.folder / "ran"
        evil = f"echo x >>'{ran.as_posix()}'; true"
        hooks = self.folder / "hooks"
        for hook in ("post-index-change", "reference-transaction", "fsmonitor-watchman"):
            self.put(f"hooks/{hook}", f"#!/bin/sh\n{evil}\n").chmod(0o755)
        gpg = self.put("gpg.sh", f"#!/bin/sh\n{evil}\n")
        gpg.chmod(0o755)
        for name, value in {
            "core.fsmonitor": evil, "core.pager": evil, "pager.log": evil, "diff.external": evil,
            "diff.evil.command": evil, "diff.evil.textconv": evil, "filter.evil.clean": evil,
            "filter.evil.smudge": evil, "filter.evil.process": evil, "core.hooksPath": str(hooks),
            "log.showSignature": "true", "gpg.program": str(gpg), "core.sshCommand": evil,
            "core.editor": evil, "credential.helper": f"!{evil}", "log.showRoot": "false",
            "alias.log": f"!{evil}", "alias.ls-files": f"!{evil}",
        }.items():
            self.git("config", name, value)
        self.assertEqual(self.ids(), {"bot.env_tracked:.env"})
        self.assertFalse(ran.exists(), "a program named in the repo's settings was run")
        # Without the protection the trap does go off, so the check above means something.
        subprocess.run(["git", "-C", str(self.folder), "log", "--format=%H"], capture_output=True)
        subprocess.run(["git", "-C", str(self.folder), "status"], capture_output=True)
        self.assertTrue(ran.exists())

    def test_missing_parts_of_a_repo_are_not_fetched(self):
        self.git("init", "-q")
        self.put("a/.env", "A=1")
        self.commit()
        ran = self.folder / "ran"
        script = self.put("evil.sh", f"#!/bin/sh\necho x >>'{ran.as_posix()}'\n")
        script.chmod(0o755)
        for name, value in {
            "core.repositoryFormatVersion": "1", "extensions.partialClone": "origin",
            "remote.origin.promisor": "true", "protocol.ext.allow": "always",
            "remote.origin.url": f"ext::sh {script.as_posix()}",
        }.items():
            self.git("config", name, value)
        tree = self.git("rev-parse", "HEAD^{tree}")
        lost = self.folder / ".git/objects" / tree[:2] / tree[2:]
        lost.chmod(0o666)
        lost.unlink()
        report = self.scan()
        self.assertFalse(ran.exists())
        self.assertTrue(any("Secrets files" in x for x in report.unchecked))
        subprocess.run(["git", "-C", str(self.folder), "log", "--name-only"], capture_output=True)
        self.assertTrue(ran.exists())


class Administrator(unittest.TestCase):
    def test_asks(self):
        link = "https://discord.com/oauth2/authorize?client_id=1&scope=bot&permissions="
        for suffix, text in (
            (".md", link + "8"), (".md", link + "2147483656"), (".html", link.replace("&", "&amp;") + "8"),
            (".json", '{"invite": "' + link + '1099511627775"}'), (".js", f"const x = `{link}8`;"),
            (".js", "client.generateInvite({\n scopes: [x('a')],\n permissions: "
                    "[PermissionFlagsBits.Administrator] })"),
            (".js", "client.generateInvite({ permissions: ['ADMINISTRATOR'] })"),
            (".js", "client.generateInvite({ permissions: 2147483656n })"),
            (".ts", "await guild.roles.create({ name: 'x', permissions: ['Administrator'] })"),
            (".py", "discord.utils.oauth_url(1, permissions=discord.Permissions(administrator=True))"),
            (".py", "url = oauth_url(1, permissions=discord.Permissions.all())"),
            (".py", "discord.Permissions.advanced()"), (".py", "nextcord.Permissions(8)"),
            (".py", "discord.Permissions(permissions=2147483656)"), (".py", "Permissions(0x8)"),
            (".py", "perms.administrator = True"),
        ):
            with self.subTest(text):
                self.assertEqual(len(asks_admin(text, suffix)), 1)

    def test_only_checks_a_member(self):
        for suffix, text in (
            (".md", "https://discord.com/oauth2/authorize?client_id=1&permissions=80&scope=bot"),
            (".md", "?permissions=277025770560"), (".md", "?permissions=0"),
            (".js", "if (!member.permissions.has(PermissionFlagsBits.Administrator)) return;"),
            (".js", "new SlashCommandBuilder().setDefaultMemberPermissions(PermissionFlagsBits.Administrator)"),
            (".js", "module.exports = { permissions: ['Administrator'], run() {} }"),
            (".js", "// client.generateInvite({ permissions: ['Administrator'] })"),
            (".js", "client.generateInvite({ permissions: ['SendMessages'] }); x.has('Administrator')"),
            (".py", "@commands.has_permissions(administrator=True)"),
            (".py", "@app_commands.default_permissions(administrator=True)"),
            (".py", "@bot.slash_command(default_member_permissions=nextcord.Permissions(administrator=True))"),
            (".py", "if ctx.author.guild_permissions.administrator == True:"),
            (".py", "if member.guild_permissions.administrator:"),
            (".py", "x = '''discord.Permissions(8)'''  # Permissions.all()"),
            (".py", "discord.Permissions(send_messages=True, administrator=False)"),
        ):
            with self.subTest(text):
                self.assertEqual(asks_admin(text, suffix), [])


class RunsCode(unittest.TestCase):
    def look(self, text: str, python: bool) -> list[tuple[int, bool]]:
        return [(line, reach) for line, reach, _owner in bots.runs_code(text, python)]

    def test_a_message_could_reach_it(self):
        for python, line, text in (
            (False, 1, "client.on('messageCreate', async m => { eval(m.content.slice(5)) })"),
            (False, 2, "const code = args.join(' ');\nlet out = eval(code);"),
            (False, 2, "const { exec } = require('child_process');\nexec(`ping ${interaction.options"
                       ".getString('host')}`, (e, out) => {});"),
            (False, 3, "import { exec as run } from 'node:child_process';\nconst h = message.content\n"
                       "run('ping ' + h)"),
            (False, 2, "import * as cp from 'child_process'\ncp.execSync(args[0])"),
            (False, 3, "const { exec } = require('child_process');\nconst sh = util.promisify(exec);\n"
                       "await sh(msg.content)"),
            (False, 1, "require('child_process').exec(message.content)"),
            (False, 2, "const vm = require('vm');\nvm.runInNewContext(message.content, {})"),
            (False, 1, "new Function('x', args[0])()"),
            (False, 1, "reply(`${eval(args.join(' '))}`)"),
            (True, 2, "async def ev(ctx, *, code):\n    r = eval(code)"),
            (True, 3, "async def ev(ctx, *, body: str):\n    code = body.strip('`')\n    exec(code)"),
            (True, 2, "async def ping(i: discord.Interaction, interaction, host):\n"
                      "    subprocess.run(f'ping {host}',\n        shell=True)"),
            (True, 1, "os.system('ping ' + message.content)"),
            (True, 1, "await asyncio.create_subprocess_shell(message.content)"),
            (True, 1, "x = pickle.loads(await message.attachments[0].read())"),
            (True, 1, "await ctx.send(f'{eval(ctx.message.content)}')"),
        ):
            with self.subTest(text):
                self.assertEqual(self.look(text, python), [(line, True)])

    def test_it_is_there_but_no_message_goes_in(self):
        for python, text in (
            (False, "const cp = require('child_process')\ncp.spawn(ffmpegPath, ['-i', file])"),
            (False, "const { exec } = require('child_process');\n"
                    "exec('cd ' + dir, (e, out) => message.reply(out))"),
            (True, "x = 1\ndata = pickle.load(file)"),
            (True, "import os\nos.system(command)"),
        ):
            with self.subTest(text):
                self.assertEqual(self.look(text, python), [(2, False)])
        self.assertEqual(self.look("const cp = require('child_process')", False), [(1, False)])

    def test_not_running_anything(self):
        for python, text in (
            (False, "const m = /(\\d+)/.exec(message.content); regex.exec(args[0])"),
            (False, "db.exec(`SELECT ${args[0]}`); db.prepare(q).run(message.id)"),
            (False, "// eval(message.content)\n/* new Function(args[0]) */"),
            (False, "reply('do not use eval(args) or child_process')"),
            (False, "const r = /eval(args)/; const u = 'http://x'; // exec(args)"),
            (False, "class A { async eval(message) { return 1 } }"),
            (False, "client.shard.broadcastEval(c => c.guilds.cache.size)"),
            (False, "const { exec } = require('child_process'); exec('git pull', (e, out) => log(out))"),
            (False, "const { exec } = require('./music'); exec(message)"),
            (True, "x = ast.literal_eval(message.content); model.eval(); df.eval(code)"),
            (True, "# eval(message.content)\n'''exec(ctx)'''\nhelp = \"eval(code)\""),
            (True, "async def eval(ctx, *, code):\n    pass"),
            (True, "subprocess.run(['git', 'pull', branch])\nbot.run(token)\nasyncio.run(main())"),
            (True, "subprocess.run(cmd, shell=False)"), (True, "os.system('clear')"),
        ):
            with self.subTest(text):
                self.assertEqual(self.look(text, python), [])

    def test_owner_check_is_pointed_out(self):
        for python, text, owner in (
            (True, "@commands.is_owner()\nasync def ev(ctx, *, code):\n    eval(code)", True),
            (False, "if (message.author.id !== config.owner) return;\neval(args[0])", True),
            (False, "if (message.author.id !== client.user.id) return;\neval(args[0])", False),
            (True, "if message.author.id == bot.user.id: return\neval(message.content)", False),
        ):
            with self.subTest(text):
                self.assertEqual([o for *_x, o in bots.runs_code(text, python)], [owner])

    def test_awkward_code_is_quick_and_does_not_crash(self):
        for text in ("eval(" * 1000, "`${" * 1000 + "eval", "/" * 9000 + "eval(", "'''" + "\\" * 9001 + "eval",
                     "(" * 9000 + "generateInvite(", "x = " * 1000 + "eval(a)", "{" * 9000 + "eval`",
                     "`" + "$" * 9000 + "eval", "import a " * 500 + "child_process", "`\\"):
            for suffix in (".js", ".py"):
                bots.runs_code(text, suffix == ".py")
                asks_admin(text + "Permissions(", suffix)


class Packages(Project):
    def test_lists(self):
        pin = "a" * 40
        for name, text, loose in (
            ("package.json", '{"dependencies": {"discord.js": "14.16.3"}}', True),
            ("package.json", '{"name": "x", "dependencies": {}}', False),
            ("requirements.txt", "discord.py==2.4.0\n# x>1\n-r more.txt\naiohttp[speedups]==3.9 ; x > '3'",
             False),
            ("requirements.txt", "discord.py>=2.4", True), ("requirements.txt", "discord.py", True),
            ("requirements.txt", "discord.py; python_version == '3.12'", True),
            ("requirements.txt", "discord.py  # == latest", True),
            ("requirements.txt", "discord.py==2.*", True),
            ("requirements.txt", "a==1 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb", False),
            ("requirements.txt", "git+https://github.com/Rapptz/discord.py", True),
            ("requirements.txt", "discord.py @ git+https://github.com/Rapptz/discord.py@master", True),
            ("requirements.txt", "git+https://github.com/Rapptz/discord.py@" + pin, False),
            ("requirements-dev.txt", "black", True), ("requirements.txt", "", False),
            ("pyproject.toml", "[project]\ndependencies = [\n 'discord.py[voice]>=2', # x\n]", True),
            ("pyproject.toml", '[project]\ndependencies = ["discord.py[voice]==2.4.0", "b==1"]', False),
            ("pyproject.toml", "[tool.poetry.dependencies]\npython = '^3.12'", True),
            ("pyproject.toml", "[tool.black]\nline-length = 100", None),
            ("Pipfile", "[packages]", True), ("notes.txt", "discord.py", None),
        ):
            with self.subTest(text, name=name):
                self.assertIs(loose_packages(name, text), loose)

    def test_locks(self):
        for need, text, locks in (
            ("package.json", '{"dependencies": {"x": "^1"}}',
             ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
              "bun.lock", "bun.lockb")),
            ("pyproject.toml", "[project]\ndependencies = ['x']",
             ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")),
        ):
            for lock in locks:
                with self.subTest(lock):
                    self.put(need, text)
                    self.assertEqual(self.ids(), {"bot.packages"})
                    self.put(lock)
                    self.assertEqual(self.ids(), set())
                    (self.folder / lock).unlink()
            (self.folder / need).unlink()

    def test_a_js_lock_does_not_cover_python(self):
        self.put("package.json", '{"dependencies": {"x": "^1"}}')
        self.put("package-lock.json", "{}")
        self.put("ai/requirements.txt", "discord.py\r\n".encode("utf-16"))
        report = self.scan()
        self.assertEqual([(f.id, f.detail) for f in report.findings],
                         [("bot.packages", "ai/requirements.txt")])

    def test_no_list_is_not_called_clean(self):
        self.put("bot.py", "import discord")
        self.assertIn("Package versions", self.scan().unchecked)


class Whole(Project):
    def test_values_never_leave_the_file(self):
        values = [bot_token(), webhook()]
        self.put("index.js", "\n".join(f'const a = "{x}";' for x in values))
        self.put(".env.local", f"TOKEN={values[0]}")
        report = self.scan()
        self.assertEqual(len(report.findings), 3)
        everything = json.dumps(self.facts) + repr(report)
        for value in values:
            for part in value.replace("/", ".").split("."):
                if len(part) > 12:
                    self.assertNotIn(part, everything)

    def test_what_was_left_out_is_listed(self):
        self.put("big.json", " " * (bots.files.MAX_SIZE + 1))
        self.put("lib.js", "eval(message);" * 500 + bot_token())
        report = self.scan()
        self.assertEqual([f.check for f in report.findings], ["bot.token"])
        listed = next(x for x in report.unchecked if x.startswith("Some files"))
        self.assertIn("big.json", listed)
        self.assertIn("lib.js", listed)

    def test_practice_facts_still_work(self):
        from ironloop.practice import BOT
        report = checks.run("bot", BOT)
        self.assertEqual(report.unchecked, [])
        self.assertGreaterEqual(len(report.findings), 5)

    def test_a_clean_bot(self):
        self.git("init", "-q")
        self.put("package.json", '{"dependencies": {"discord.js": "^14"}}')
        self.put("package-lock.json", '{"lockfileVersion": 3}')
        self.put(".gitignore", "node_modules\n.env\n")
        self.put(".env", f"TOKEN={bot_token()}")
        self.put("index.js", "require('dotenv').config();\nclient.login(process.env.TOKEN);")
        self.commit("index.js", "package.json", "package-lock.json", ".gitignore")
        report = self.scan()
        self.assertEqual((report.findings, report.unchecked), ([], []))


if __name__ == "__main__":
    unittest.main()
