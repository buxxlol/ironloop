"""Fixing, testing again and undoing. No real command can run: every test uses a made-up one."""

import contextlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from ironloop import __main__ as cli
from ironloop import actions, ai, engine as engine_module, practice, server
from ironloop.actions import ActionError, Unchanged
from ironloop.engine import Engine, Journal
from ironloop.hosts import PracticeHost
from ironloop.model import Finding


def setUpModule():
    guard = mock.patch.object(actions, "command", side_effect=AssertionError("a real command"))
    guard.start()
    unittest.addModuleCleanup(guard.stop)


class Folder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()


class Server:
    """A made-up Linux server. Its firewall follows ufw's own rules for rules that look alike."""

    def __init__(self, rules=(), on=False, ports=(22,), ssh=None):
        self.rules, self.on, self.ports = [list(r) for r in rules], on, ports
        self.ssh = {"pubkeyauthentication": "yes",
                    "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2"} | (ssh or {})
        self.fails, self.ran, self.config = {}, [], None

    def __call__(self, args, *_more):
        self.ran.append(" ".join(args))
        for start, error in self.fails.items():
            if self.ran[-1].startswith(start):
                raise error
        if args[0] == "ufw":
            return self.ufw([a for a in args[1:] if a != "--force"])
        if args == ["sshd", "-T"]:
            settings = dict(self.ssh)
            if self.config and self.config.exists():
                for line in self.config.read_text().splitlines():
                    name, value = line.lower().split(" ", 1)
                    settings[name] = {"prohibit-password": "without-password"}.get(value, value)
            return "\n".join([*(f"port {p}" for p in self.ports), *(f"{k} {v}" for k, v in settings.items())])
        return ""

    def ufw(self, args):
        if args == ["show", "added"]:
            return "\n".join(["Added user rules (see 'ufw status' for running firewall):", *(
                f"ufw {verb} {target}" + (f" comment '{note}'" if note else "")
                for verb, target, note in self.rules)] or ["(None)"])
        if args in (["enable"], ["disable"]):
            self.on = args == ["enable"]
            return ""
        delete, first = args[0] == "delete", args[0] == "prepend"
        args = args[1:] if delete or first else args
        rule = [args[0], args[1], args[3] if "comment" in args else ""]
        same = next((r for r in self.rules if r[1] == rule[1]), None)
        if delete:
            if same and same[0] == rule[0]:
                self.rules.remove(same)
        elif same and not first:
            same[:] = rule
        elif not same:
            self.rules.insert(0 if first else len(self.rules), rule)
        return ""  # prepending beside a rule that looks the same does nothing and reports no error

    def run(self, kind, **args):
        with mock.patch.object(actions, "command", self), \
                mock.patch.object(actions.shutil, "which", return_value="/usr/sbin/sshd"):
            actions.lookup({"kind": kind, "args": args}).run(args)


class Firewall(unittest.TestCase):
    def test_turning_it_on_and_off_leaves_the_owners_rules_alone(self):
        for before in ([], [["allow", "22/tcp", ""]], [["limit", "22/tcp", "my rule"]],
                       [["allow", "22", ""], ["allow", "OpenSSH", ""]], [["deny", "3306/tcp", ""]]):
            with self.subTest(before=before):
                box = Server(before)
                box.run("nix.ufw", on=True, allow=[22, 443])
                self.assertTrue(box.on)
                self.assertTrue({"22/tcp", "443/tcp"} <= {r[1] for r in box.rules if r[0] != "deny"})
                box.run("nix.ufw", on=False, allow=[22, 443])
                self.assertEqual((box.on, box.rules), (False, before))

    def test_ssh_is_allowed_before_the_firewall_starts(self):
        box = Server()
        box.run("nix.ufw", on=True, allow=[22])
        self.assertLess(box.ran.index("ufw allow 22/tcp comment ironloop"),
                        box.ran.index("ufw --force enable"))

    def test_it_is_not_turned_on_when_that_could_lock_the_owner_out(self):
        for box in (Server([["deny", "22/tcp", ""]]), Server([["reject", "from 1.2.3.4", ""]]),
                    Server(ports=(2222,)), Server(ports=(22, 2222))):
            before = [list(r) for r in box.rules]
            with self.assertRaises(Unchanged):
                box.run("nix.ufw", on=True, allow=[22])
            self.assertEqual((box.on, box.rules), (False, before))

    def test_it_is_not_turned_on_if_a_rule_could_not_be_added(self):
        box = Server()
        box.fails["ufw allow 443"] = ActionError("no")
        with self.assertRaises(ActionError):
            box.run("nix.ufw", on=True, allow=[22, 443])
        self.assertFalse(box.on)
        box.run("nix.ufw", on=False, allow=[22, 443])  # what the engine does next
        self.assertEqual(box.rules, [])

    def test_blocking_a_port_works_and_is_reversed_exactly(self):
        for before in ([], [["allow", "22/tcp", ""]], [["allow", "6379/tcp", ""], ["allow", "22", ""]],
                       [["limit", "6379/tcp", "for the shop"]], [["allow", "6379", ""]]):
            with self.subTest(before=before):
                box = Server(before, on=True)
                box.run("nix.ufw_port", port=6379, on=True)
                first = next(r for r in box.rules if r[1].startswith("6379"))
                self.assertEqual(first[:2], ["deny", "6379/tcp"])
                box.run("nix.ufw_port", port=6379, on=False)
                self.assertEqual(box.rules, before)

    def test_blocking_refuses_the_ssh_port_and_the_owners_own_block(self):
        for box in (Server(on=True, ports=(5900,)), Server([["deny", "5900/tcp", "mine"]], on=True)):
            before = [list(r) for r in box.rules]
            with self.assertRaises(Unchanged):
                box.run("nix.ufw_port", port=5900, on=True)
            box.run("nix.ufw_port", port=5900, on=False)
            self.assertEqual(box.rules, before)


class Ssh(Folder):
    def setUp(self):
        super().setUp()
        self.file = self.folder / "00-ironloop.conf"
        patch = mock.patch.object(actions, "SSH_FILE", self.file)
        patch.start()
        self.addCleanup(patch.stop)

    def box(self, **ssh):
        box = Server(ssh={"permitrootlogin": "yes", "passwordauthentication": "yes"} | ssh)
        box.config = self.file
        return box

    def fix(self, box, setting, value):
        box.run("nix.ssh", setting=setting, value=value)

    def test_each_value_is_applied_and_reversed(self):
        for setting, value in (("PermitRootLogin", "no"), ("PermitRootLogin", "prohibit-password"),
                               ("PasswordAuthentication", "no"), ("PermitEmptyPasswords", "no")):
            box = self.box()
            self.fix(box, setting, value)
            self.assertEqual(self.file.read_text(), f"{setting} {value}\n")
            self.assertEqual(box.ran[-1], "systemctl reload ssh")
            self.fix(box, setting, None)
            self.assertFalse(self.file.exists())

    def test_two_settings_can_be_undone_in_either_order(self):
        for first, second in (("PermitRootLogin", "PasswordAuthentication"),
                              ("PasswordAuthentication", "PermitRootLogin")):
            box = self.box()
            self.fix(box, "PermitRootLogin", "no")
            self.fix(box, "PasswordAuthentication", "no")
            self.fix(box, first, None)
            self.assertEqual(self.file.read_text(), f"{second} no\n")
            self.fix(box, second, None)
            self.assertFalse(self.file.exists())

    def test_any_failure_puts_the_file_back(self):
        self.file.write_text("PermitEmptyPasswords no\n")
        for step in ("sshd -t", "sshd -T", "systemctl reload"):
            box = self.box()
            box.fails[step] = ActionError("no")
            with self.subTest(step=step), self.assertRaises(Unchanged):
                self.fix(box, "PermitRootLogin", "no")
            self.assertEqual(self.file.read_text(), "PermitEmptyPasswords no\n")
            # The second reload puts a server that had already read the new file back to the old one.
            self.assertEqual(box.ran.count("systemctl reload ssh"), 2 * (step == "systemctl reload"))

    def test_a_setting_that_does_not_take_effect_is_put_back(self):
        box = self.box()
        box.config = None  # something else decides the value
        with self.assertRaises(Unchanged):
            self.fix(box, "PasswordAuthentication", "no")
        self.assertFalse(self.file.exists())
        self.assertNotIn("systemctl reload ssh", box.ran)

    def test_passwords_stay_on_when_keys_do_not_work(self):
        for broken in ({"pubkeyauthentication": "no"}, {"authorizedkeysfile": "/etc/ssh/keys/%u"}):
            for setting in ("PasswordAuthentication", "PermitRootLogin"):
                with self.subTest(broken=broken), self.assertRaisesRegex(ActionError, "lock you out"):
                    self.fix(self.box(**broken), setting, "no")
                self.assertFalse(self.file.exists())


class GitIgnore(Folder):
    def test_only_the_added_line_is_taken_out(self):
        path = self.folder / ".gitignore"
        for before in (None, b"", b"logs", b"logs\n", b"logs\r\n", b"logs\r\nx", b"\n",
                       "caf\u00e9".encode()):
            with self.subTest(before=before):
                path.unlink(missing_ok=True)
                if before is not None:
                    path.write_bytes(before)
                fix = {"kind": "bot.gitignore", "args": {"folder": str(self.folder), "on": True}}
                undo = actions.undo_for(fix, {})
                for action in (fix, undo, undo):  # a second undo changes nothing more
                    actions.lookup(action).run(action["args"])
                    self.assertEqual(b".env" in (path.read_bytes() if path.exists() else b""),
                                     action is fix)
                self.assertEqual(path.read_bytes() if path.exists() else None, before)

    def test_later_edits_survive_the_undo(self):
        path = self.folder / ".gitignore"
        args = {"folder": str(self.folder), "on": False}
        for was, now in (("missing", b"mine\n"), ("no newline", b"logs\nmine\n")):
            path.write_bytes(now.replace(b"mine\n", b".env\nmine\n"))
            actions._run_gitignore(args | {"was": was})
            self.assertEqual(path.read_bytes(), now)

    def test_a_file_that_is_not_text_is_left_alone(self):
        path = self.folder / ".gitignore"
        path.write_bytes(b"\xff\xfea\x00")
        with self.assertRaises(Unchanged):
            actions._run_gitignore({"folder": str(self.folder), "on": True})
        self.assertEqual(path.read_bytes(), b"\xff\xfea\x00")


class Fixing(Folder):
    def setUp(self):
        super().setUp()
        self.path = self.folder / "journal.json"
        self.host = practice.hosts()[0]
        self.engine = Engine(self.host, Journal(self.path), practice.INTEL)
        self.engine.scan()

    def saved(self):
        return [(e["finding"], e["status"]) for e in json.loads(self.path.read_text())]

    def ids(self):
        return {f.id for f in self.engine.report.findings}

    def test_every_practice_fix_closes_and_every_undo_restores(self):
        for host in practice.hosts():
            engine = Engine(host, Journal(None), practice.INTEL)
            engine.scan()
            for finding in list(engine.report.findings):
                if not finding.action:
                    continue
                with self.subTest(finding=finding.id):
                    before = host.collect()
                    entry = engine.fix(finding.id)
                    self.assertEqual(entry["status"], "closed")
                    self.assertNotIn(finding.id, {f.id for f in engine.report.findings})
                    engine.undo(entry["id"])
                    self.assertEqual(host.collect(), before)

    def test_all_fixes_undone_in_any_order(self):
        for host in practice.hosts():
            for flip in (1, -1):
                engine, before = Engine(host, Journal(None), practice.INTEL), host.collect()
                engine.scan()
                done = [engine.fix(f.id)["id"] for f in list(engine.report.findings) if f.action]
                for entry_id in done[::flip]:
                    engine.undo(entry_id)
                self.assertEqual(host.collect(), before)

    def test_the_undo_is_saved_before_the_change(self):
        with mock.patch.object(self.host, "apply", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.engine.fix("win.rdp")
        self.assertEqual(self.saved(), [("win.rdp", "started")])
        later = Engine(self.host, Journal(self.path))
        self.assertEqual(later.undo(later.history()[0]["id"])["status"], "undone")

    def test_nothing_is_changed_if_the_undo_cannot_be_saved(self):
        with mock.patch.object(actions, "write_file", side_effect=OSError("disk full")), \
                mock.patch.object(self.host, "apply") as apply, self.assertRaises(OSError):
            self.engine.fix("win.rdp")
        apply.assert_not_called()
        self.assertEqual(self.engine.history(), [])

    def test_a_fix_that_stops_halfway_is_taken_back(self):
        real, calls = self.host.apply, []

        def halfway(action):
            calls.append(action["args"]["on"])
            real(action)
            if len(calls) == 1:
                raise ValueError("timed out")
        with mock.patch.object(self.host, "apply", halfway), self.assertRaises(ValueError):
            self.engine.fix("win.rdp")
        self.assertEqual((calls, self.saved()), ([False, True], [("win.rdp", "failed")]))
        self.assertTrue(self.host.facts["rdp"])

    def test_a_refused_fix_runs_no_undo(self):
        with mock.patch.object(self.host, "apply", side_effect=Unchanged("no")) as apply, \
                self.assertRaises(ActionError):
            self.engine.fix("win.rdp")
        self.assertEqual((apply.call_count, self.saved()), (1, [("win.rdp", "failed")]))

    def test_an_undo_that_fails_can_be_tried_again(self):
        entry = self.engine.fix("win.rdp")
        with mock.patch.object(self.host, "apply", side_effect=ActionError("no")), \
                self.assertRaises(ActionError):
            self.engine.undo(entry["id"])
        self.assertEqual(self.saved(), [("win.rdp", "closed")])
        self.engine.undo(entry["id"])
        self.assertEqual(self.saved(), [("win.rdp", "undone")])
        with self.assertRaises(ActionError):
            self.engine.undo(entry["id"])

    def test_a_fix_that_did_not_work_is_undone(self):
        with mock.patch.object(self.host, "apply") as apply:
            entry = self.engine.fix("win.rdp")
        self.assertEqual([c.args[0]["args"]["on"] for c in apply.call_args_list], [False, True])
        self.assertEqual(entry["status"], "did not work")

    def test_if_taking_it_back_fails_the_owner_is_told_and_can_undo(self):
        with mock.patch.object(self.host, "apply", side_effect=[None, ActionError("no")]), \
                self.assertRaisesRegex(ActionError, "still be in place"):
            self.engine.fix("win.rdp")
        self.assertEqual(self.saved(), [("win.rdp", "started")])

    def test_a_retest_that_could_not_look_is_never_called_closed(self):
        real = self.host.collect
        for collect in (lambda: real() | {"rdp": None}, mock.Mock(side_effect=ActionError("no"))):
            self.host.facts["rdp"] = True
            self.engine.scan()
            with mock.patch.object(self.host, "collect", collect), \
                    self.assertRaisesRegex(ActionError, "could not be tested"):
                self.engine.fix("win.rdp")
            self.assertEqual(self.saved()[-1], ("win.rdp", "started"))

    def test_the_same_thing_cannot_be_fixed_twice(self):
        self.engine.fix("win.rdp")
        with self.assertRaises(ActionError):
            self.engine.fix("win.rdp")
        self.assertEqual(len(self.saved()), 1)

    def test_an_old_scan_is_refreshed_before_a_fix(self):
        self.engine.scanned_at -= 3600
        self.host.facts["rdp"] = False  # the owner already turned it off
        with self.assertRaises(ActionError):
            self.engine.fix("win.rdp")
        self.engine.scanned_at -= 3600
        self.host.facts["shares"][0]["everyone"] = "Read"  # was "Full"
        with self.assertRaisesRegex(ActionError, "changed since"):
            self.engine.fix("win.share:Homework")
        self.assertFalse(self.path.exists())
        self.assertEqual(self.engine.fix("win.share:Homework")["undo"]["args"]["access"], "Read")

    def test_a_scan_that_fails_keeps_the_last_result(self):
        before = self.engine.facts, self.engine.report
        with mock.patch.object(self.host, "collect", return_value={"firewall": 5}), \
                self.assertRaises(Exception):
            self.engine.scan()
        self.assertEqual((self.engine.facts, self.engine.report), before)

    def test_two_running_copies_keep_each_others_undo(self):
        other = Engine(practice.hosts()[0], Journal(self.path), practice.INTEL)
        other.scan()
        entry = self.engine.fix("win.rdp")
        other.fix("win.guest")
        self.assertEqual(self.saved(), [("win.rdp", "closed"), ("win.guest", "closed")])
        self.engine.undo(entry["id"])
        with self.assertRaises(ActionError):  # already undone by the other copy
            other.undo(entry["id"])
        self.assertEqual(self.saved(), [("win.rdp", "undone"), ("win.guest", "closed")])

    def test_a_damaged_undo_list_is_kept_and_explained(self):
        good = {"id": "a", "target": "t", "title": "t", "status": "closed", "time": 1}
        for text in ("", "{", "{}", "[1]", "[" * 100_000, "\x00", json.dumps([good | {"time": "x"}]),
                     json.dumps([good | {"id": None}]), json.dumps([good]).replace("1", "NaN")):
            self.path.write_text(text)
            with self.subTest(text=text[:20]), self.assertRaisesRegex(ActionError, "cannot be read"):
                Journal(self.path)
            with self.assertRaises(ActionError):
                self.engine.fix("win.rdp")
            self.assertEqual(self.path.read_text(), text)
        self.assertTrue(self.host.facts["rdp"])

    def test_the_story_reads_in_order(self):
        self.engine.scan()
        count = len(self.engine.report.findings)
        self.assertEqual(self.engine.events[-1]["text"], f"Still {count} weaknesses.")
        self.engine.events.clear()
        self.engine.fix("win.smb1")
        self.assertEqual([e["team"] for e in self.engine.events], ["blue", "pentest", "pentest", "red"])
        self.assertTrue(self.engine.events[2]["text"].startswith("Closed: "))
        self.engine.plan = "an older plan"
        self.engine.events.clear()
        with mock.patch.object(self.host, "apply"):
            self.engine.fix("win.rdp")
        self.assertEqual([e["team"] for e in self.engine.events], ["blue", "pentest", "pentest", "red"])
        self.assertTrue(self.engine.events[2]["text"].startswith("It still works"))

    def test_one_weakness_is_not_called_weaknesses(self):
        engine = Engine(PracticeHost("bot", {  # everything but the unpinned packages
            name: [] if isinstance(value, list) else value
            for name, value in practice.BOT.items()}), Journal(None))
        engine.scan()
        engine.scan()
        self.assertEqual(engine.events[-1]["text"], "Still 1 weakness.")


class Watching(unittest.TestCase):
    def test_a_failing_check_waits_for_its_turn(self):
        desk = server.Desk(Engine(practice.hosts()[0], Journal(None)), None)
        desk.watching, starts = True, []

        def collect():
            starts.append(1)
            raise ActionError("no")
        naps = iter([0.05] * 3)
        real_sleep = time.sleep
        with mock.patch.object(desk.engine.host, "collect", collect), \
                mock.patch.object(server.time, "sleep", lambda _s: real_sleep(next(naps))), \
                self.assertRaises(StopIteration):
            server.watch([desk])
        self.assertEqual((starts, desk.error), ([1], "no"))


class CommandLine(Folder):
    def setUp(self):
        super().setUp()
        self.bot = self.folder / "bot"
        self.bot.mkdir()
        (self.bot / ".env").write_text("A=1")
        for patch in (mock.patch.object(cli, "HOME", self.folder / "home"),
                      mock.patch.object(cli.intel, "load", side_effect=AssertionError("no download")),
                      mock.patch.object(cli.hosts, "this_machine", side_effect=AssertionError("PC"))):
            patch.start()
            self.addCleanup(patch.stop)

    def run_cli(self, *args, typed=None):
        out, err = (io.TextIOWrapper(io.BytesIO(), encoding="utf-8") for _ in range(2))
        answer = mock.Mock(side_effect=EOFError if typed is None else [typed])
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("builtins.input", answer):
            try:
                code = cli.main(list(args))
            except SystemExit as stop:
                code = stop.code
        for stream in (out, err):
            stream.flush()
        return code, out.buffer.getvalue().decode(), err.buffer.getvalue().decode()

    def on_bot(self, job, *args, **more):
        return self.run_cli(job, *args, "--only-bot", "--bot", str(self.bot), **more)

    def test_help(self):
        for job in ("practice", "dashboard", "scan", "fix", "undo"):
            code, out, _ = self.run_cli(job, "--help")
            self.assertEqual(code, 0)
            self.assertNotRegex(out, r"(?m)^  (--\S+|id)$")  # every option says what it does
        self.assertIn("usage", self.run_cli()[1])

    def test_a_bot_can_be_checked_fixed_and_undone_without_checking_the_pc(self):
        code, out, _ = self.on_bot("scan")
        self.assertEqual(code, 0)
        self.assertIn('fix "bot.env_ignored:.env" --only-bot --bot FOLDER', out)
        self.assertEqual(json.loads(self.on_bot("scan", "--json")[1])[0]["findings"][0]["id"],
                         "bot.env_ignored:.env")
        for typed in (None, "", "y", "no"):
            code, out, _ = self.on_bot("fix", "bot.env_ignored:.env", typed=typed)
            self.assertEqual((code, "Nothing was changed." in out), (1, True))
            self.assertFalse((self.bot / ".gitignore").exists())
        code, out, _ = self.on_bot("fix", "bot.env_ignored:.env", typed="YES")
        self.assertEqual(code, 0)
        self.assertEqual((self.bot / ".gitignore").read_text(), ".env\n")
        undo = json.loads((self.folder / "home/journal.json").read_text())[0]["id"]
        self.assertIn(f"undo {undo}", out)
        self.assertIn(undo, self.on_bot("undo", "nope")[2])
        self.assertEqual(self.on_bot("undo", undo)[0], 0)
        self.assertFalse((self.bot / ".gitignore").exists())

    def test_server_fixes_are_only_offered_when_asked_for(self):
        for args, wanted in ((("scan",), False), (("scan", "--server-fixes"), True)):
            with mock.patch.object(cli.hosts, "this_machine", side_effect=ActionError("stop")) as host:
                self.run_cli(*args)
            host.assert_called_once_with(None, wanted)

    def test_errors_are_one_clear_line(self):
        for args, text in (
            (("scan", "--only-bot"), "needs at least one --bot"),
            (("scan", "--only-bot", "--bot", str(self.folder / "none")), "is not a folder"),
            (("fix", "nope", "--only-bot", "--bot", str(self.bot)), "not there now"),
            (("undo", "nope", "--only-bot", "--bot", str(self.bot)), "no fix with that ID"),
        ):
            code, _, err = self.run_cli(*args)
            self.assertEqual((code, len(err.splitlines())), (1, 1), err)
            self.assertIn(text, err)
        with mock.patch.object(cli.BotHost, "collect", side_effect=ValueError("odd")):
            self.assertIn("Something went wrong: odd", self.on_bot("scan")[2])
        with mock.patch.object(cli.BotHost, "collect", side_effect=KeyboardInterrupt):
            self.assertEqual(self.on_bot("scan")[0], 1)

    def test_a_port_that_cannot_be_used(self):
        desks = [server.Desk(Engine(practice.hosts()[2], Journal(None)), None)]
        http, _ = server.make_server(desks)
        self.addCleanup(http.server_close)
        for port in (http.server_port, 99999):
            code, _, err = self.run_cli("practice", "--no-ai", "--no-open", "--port", str(port))
            self.assertEqual(code, 1)
            self.assertIn("Pick another with --port", err)

    def test_a_missing_model_is_explained_and_not_used(self):
        with mock.patch.object(ai, "pick_model", return_value=None), \
                mock.patch.object(server, "make_server", side_effect=OSError), \
                mock.patch.object(server, "Desk") as desk:
            err = self.run_cli("practice", "--no-open", "--model", "x:cloud")[2]
        self.assertIn("no model called x:cloud", err)
        self.assertTrue(all(call.args[1] is None for call in desk.call_args_list))

    def test_hostile_names_are_never_printed_as_a_command_to_paste(self):
        action = {"kind": "win.rdp", "args": {"on": False}}
        for name in ("$(reboot)", "`reboot`", 'a" ; reboot; "', "a\nreboot", "!!", "%x%", "a\\"):
            line = cli.how_to_fix(Finding("nix.writable", f"/etc/cron.d/{name}", 4, "t", action=action), False)
            self.assertNotIn("/etc/cron.d", line)
        ssh = {"kind": "nix.ssh", "args": {"setting": "PermitRootLogin", "value": "no"}}
        self.assertTrue(cli.how_to_fix(Finding("nix.ssh_root", "", 4, "t", action=ssh)).endswith(
            '"nix.ssh_root" --server-fixes'))
        self.assertIn('"win.port:445"', cli.how_to_fix(Finding("win.port", "445", 4, "t", action=action), False))
        self.assertEqual(cli.plain("a\x1b[2Jb\r\u202ec"), "a?[2Jb??c")


class Practice(unittest.TestCase):
    def test_the_best_routes_are_sensible(self):
        best = {}
        for host in practice.hosts():
            engine = Engine(host, Journal(None), practice.INTEL)
            engine.scan()
            found = engine.routes()
            self.assertEqual(found, sorted(found, key=lambda r: -r["score"]))
            self.assertEqual(len({r["id"] for r in found}), len(found))
            best[host.kind] = found[0]["id"].split(":")[0]
        self.assertEqual(best, {"windows": "win.smb1", "linux": "nix.ssh_root", "bot": "bot.token"})


class Windows(unittest.TestCase):
    """The parts of the PowerShell text that make an undo safe to repeat."""

    def script(self, kind, **args):
        with mock.patch.object(actions, "command", return_value="") as command:
            actions.lookup({"kind": kind, "args": args}).run(args)
        return command.call_args.args[0][-1]

    def test_undo_is_safe_when_the_change_never_happened(self):
        self.assertIn("Where-Object DisplayName -eq", self.script("win.block_port", port=80, on=False))
        path = "C:\\a b\\c.exe"
        text = self.script("win.service_path", name="S", old=path, new=f'"{path}"')
        self.assertLess(text.index("-ceq $env:IRONLOOP_NEW) { exit }"), text.index("throw 'the service"))


if __name__ == "__main__":
    unittest.main()
