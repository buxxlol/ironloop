"""Linux checks, run against recorded output, so they work on any computer.

Where the output comes from:
[ufw]      ufw's own recorded test results: git.launchpad.net/ufw, tests/root/live_apps/result
           (status verbose) and tests/root/live/result. Lines for interfaces, comments and ranges
           follow get_status() in src/backend_iptables.py, and `show added` get_show_added() in
           src/frontend.py. Settings file: conf/ufw.defaults.
[ssh-log]  en.wikibooks.org/wiki/OpenSSH/Logging_and_Troubleshooting. Format: auth_log() in OpenSSH
           auth.c. The key and fingerprint used with it here are made up.
[sshd-T]   servconf.c in OpenSSH 8.9, 9.6 and 10.0: "without-password" is first in
           multistate_permitrootlogin, so it is printed for prohibit-password too. Other lines:
           www.debian-fr.org/uploads/short-url/42W68yTajM8XuFEoAG61OPufWCz.txt
[privsep]  bugs.launchpad.net/ubuntu/+source/openssh/+bug/2107356 (Ubuntu 24.04.2)
[ss-java]  github.com/Jamal-Akhras/fennas/issues/2
[ss-systemd] github.com/coding-to-music/coding-to-music.github.io/issues/332
[ss-docker] www.virtua.cloud/learn/en/tutorials/docker-ufw-firewall-fix-vps
[ss-made]  written for this test in the same format; no recorded copy was found
[apt]      github.com/ubuntu/ubuntu-report/issues/57 and apt's test/integration/test-apt-cli-list.
           Security lines are the same format with another suite. Translations: apt's po/ja.po
[oracle]   gist.github.com/mahata/856b769952bf3f0a3d70abe7ae16a217 and
           meta.discourse.org/t/sudo-iptables-s-brings-way-too-many-terms/166893 (shortened)
[nft]      the shape of nftables' tests/shell/testcases/**/dumps/*.json-nft (Debian 1.1.3-1) and
           libnftables-json(5); the rules are written for this test
[xtables]  iptables 1.8.9 iptables/xtables-save.c
[sudoers]  sudoers(5) in Debian 12, and cloud-init config/cloud.cfg.tmpl
[cloud]    cloud-init cloudinit/ssh_util.py DISABLE_USER_OPTS
"""

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ironloop import actions, checks, linux
from ironloop.actions import ActionError
from ironloop.practice import INTEL, LINUX

BLOB = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + b"k" * 32).decode()
PRINT = "SHA256:" + base64.b64encode(
    hashlib.sha256(base64.b64decode(BLOB)).digest()).decode().rstrip("=")
KEY = f"ssh-ed25519 {BLOB} fred@laptop\n"
SESSION = ["198.51.100.135", "23154", "203.0.113.9", "22"]
SIGN_IN = f"Accepted publickey for fred from 198.51.100.135 port 23154 ssh2: ED25519 {PRINT}\n"

UFW_HEAD = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
"""


def ufw(rules: str, *ports: int) -> list[int]:
    return linux.parse_ufw(UFW_HEAD + rules, list(ports))[1]


def scan(**facts):
    """The practice server, with some facts changed."""
    return checks.run("linux", LINUX | facts)


def find(report, finding_id: str):
    return next((f for f in report.findings if f.id == finding_id), None)


class Ports(unittest.TestCase):
    def ports(self, text):
        return [(x["port"], x["process"]) for x in linux.parse_ss(text)]

    def test_public_addresses(self):
        self.assertEqual(self.ports(  # [ss-made] and [ss-systemd]
            'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))\n'
            'LISTEN 0 511 [::]:80 [::]:* users:(("nginx",pid=9,fd=7),("nginx",pid=8,fd=7))\n'
            'LISTEN 0      4096               *:9090               *:*     '
            'users:(("systemd",pid=1,fd=57))\n'
            'LISTEN 0 128 [fe80::1]%eth0:5432 [::]:* \n'),
            [(22, "sshd"), (80, "nginx"), (9090, "systemd"), (5432, "")])

    def test_loopback_is_not_public(self):
        self.assertEqual(self.ports(  # [ss-made], [ss-java] and [ss-docker]
            'LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=6,fd=14))\n'
            'LISTEN 0 128 [::1]:631 [::]:* users:(("cupsd",pid=7,fd=6))\n'
            'LISTEN 0      100    [::ffff:127.0.0.1]:8080            *:*    '
            'users:(("java",pid=1552,fd=12))\n'
            'LISTEN 0      4096      127.0.0.1:8080      0.0.0.0:*    '
            'users:(("docker-proxy",pid=12345,fd=4))\n'), [])

    def test_socket_activated_ssh_names_sshd(self):  # [ss-made]
        for users in ('("systemd",pid=1,fd=90),("sshd",pid=7,fd=3)',
                      '("sshd",pid=7,fd=3),("systemd",pid=1,fd=90)'):
            self.assertEqual(self.ports(f"LISTEN 0 4096 *:22 *:* users:({users})"), [(22, "sshd")])

    def test_docker_ports_stay_open_behind_ufw(self):
        report = scan(allowed=[22])
        self.assertIsNone(find(report, "nix.port:3306").action)
        self.assertIsNone(find(report, "nix.port:6379"))

    def test_ssh_on_an_odd_port_is_never_blocked(self):
        for process, ssh_port in (("systemd", 23), ("sshd", None)):
            report = scan(listening=[{"port": 23, "process": process}], allowed=[23],
                          ssh_port=ssh_port)
            self.assertIsNone(find(report, "nix.port:23"))

    def test_remote_desktop_is_only_closed_from_ssh(self):
        facts = {"listening": [{"port": 3389, "process": "xrdp"}], "allowed": [3389]}
        self.assertIsNone(find(scan(**facts, ssh_session=False), "nix.port:3389").action)
        self.assertTrue(find(scan(**facts, ssh_session=True), "nix.port:3389").action)


class Ufw(unittest.TestCase):
    def test_recorded_output(self):  # [ufw], as printed
        rules = (
            "80/tcp (Apache)            ALLOW IN    Anywhere                  \n"
            "137,138/udp (Samba)        ALLOW IN    Anywhere                  \n"
            "139,445/tcp (Samba)        ALLOW IN    53/tcp (Bind9)            \n"
            "80/tcp (Apache (v6))       ALLOW IN    Anywhere (v6)             \n"
            "139,445/tcp (Samba (v6))   ALLOW IN    Anywhere (v6)             \n")
        self.assertEqual(ufw(rules, 80, 137, 139, 445, 5432), [80, 139, 445])

    def test_one_address_is_not_everyone(self):
        self.assertEqual(ufw("3306 ALLOW IN 10.0.0.0/8\nAnywhere ALLOW IN 203.0.113.5\n", 3306), [])
        # Blocking one address leaves the port open to everyone else.
        self.assertEqual(ufw("3306 DENY IN 203.0.113.5\n3306 ALLOW IN Anywhere\n", 3306), [3306])

    def test_lists_ranges_and_whole_machine(self):
        self.assertEqual(ufw("6000:6010,7000/tcp LIMIT IN Anywhere\n", 5999, 6005, 7000),
                         [6005, 7000])
        self.assertEqual(ufw("Anywhere ALLOW IN Anywhere\n", 6379), [6379])
        self.assertEqual(ufw("Anywhere/udp ALLOW IN Anywhere\n", 6379), [])

    def test_first_match_wins_and_ipv6_is_separate(self):
        self.assertEqual(ufw("6379/tcp DENY IN Anywhere\n6379/tcp ALLOW IN Anywhere\n", 6379), [])
        self.assertEqual(ufw("6379/tcp DENY IN Anywhere\n6379/tcp (v6) ALLOW IN Anywhere (v6)\n"
                             "6379/tcp (v6) DENY IN Anywhere (v6)\n", 6379), [6379])

    def test_interfaces_and_addresses(self):
        self.assertEqual(ufw("Anywhere on wg0 ALLOW IN Anywhere\n", 5432), [])
        self.assertEqual(ufw("5432/tcp on eth0 ALLOW IN Anywhere  # db\n", 5432), [5432])
        self.assertEqual(ufw("192.168.0.1 25/tcp DENY IN Anywhere\n25/tcp ALLOW IN Anywhere\n", 25),
                         [25])
        self.assertEqual(ufw("Anywhere ALLOW OUT Anywhere\nAnywhere ALLOW FWD Anywhere\n", 25), [])

    def test_default_allow_is_not_a_firewall(self):
        text = UFW_HEAD.replace("deny (incoming)", "allow (incoming)") + "23 DENY IN Anywhere\n" \
            "23 (v6) DENY IN Anywhere (v6)\n"
        self.assertEqual(linux.parse_ufw(text, [22, 23]), ("open", [22]))
        finding = find(scan(ufw="open", allowed=[22]), "nix.firewall")
        self.assertIsNone(finding.action)
        self.assertLess(finding.detail.index("ufw allow 22/tcp"), finding.detail.index("default"))

    def test_unknown_output_is_not_inactive(self):
        self.assertEqual(linux.parse_ufw("Status: inactive\n", [22]), ("inactive", []))
        for text in ("Status: Aktiv\n", "", "Status: active\n"):
            with self.assertRaises(ValueError):
                linux.parse_ufw(text, [22])

    def test_output_is_asked_for_in_english(self):
        with mock.patch.object(actions.subprocess, "run") as run, \
                mock.patch.dict(os.environ, {"LANGUAGE": "de", "LC_ALL": "de_DE.UTF-8"}):
            run.return_value = mock.Mock(returncode=0, stdout="")
            linux._read("ufw", "status")
        env = run.call_args.kwargs["env"]
        # ufw is written in Python, which reads LANGUAGE before LC_ALL.
        self.assertEqual((env["LC_ALL"], env["LANGUAGE"]), ("C.UTF-8", "C"))


ORACLE = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [463:49013]
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
COMMIT
"""
DOCKER = """*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:f2b-sshd - [0:0]
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A FORWARD -j DOCKER-USER
-A DOCKER-ISOLATION-STAGE-2 -o docker0 -j DROP
-A f2b-sshd -s 192.0.2.7/32 -j REJECT --reject-with icmp-port-unreachable
COMMIT
"""


def nft(*items) -> str:
    return json.dumps({"nftables": [{"metainfo": {"json_schema_version": 1}}, *items]})


def chain(name, table="filter", **more):
    return {"chain": {"family": "inet", "table": table, "name": name, "handle": 0} | more}


def rule(name, *expr, table="filter"):
    return {"rule": {"family": "inet", "table": table, "chain": name, "handle": 0,
                     "expr": list(expr)}}


HOOK = {"type": "filter", "hook": "input", "prio": 0, "policy": "accept"}


class OtherFirewalls(unittest.TestCase):
    def test_iptables(self):
        self.assertTrue(linux.iptables_blocks(ORACLE))  # [oracle]
        self.assertTrue(linux.iptables_blocks("*filter\n:INPUT DROP [0:0]\nCOMMIT\n"))
        self.assertTrue(linux.iptables_blocks(
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j MINE\n-A MINE -j DROP\nCOMMIT\n"))
        self.assertFalse(linux.iptables_blocks(DOCKER))
        self.assertFalse(linux.iptables_blocks(""))
        with self.assertRaises(ValueError):  # [xtables]
            linux.iptables_blocks("# Table `firewalld' is incompatible, use 'nft' tool.\n")

    def test_nft(self):  # [nft]
        drop, jump = {"drop": None}, {"jump": {"target": "zones"}}
        banned = {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                            "right": "@addr-set-sshd"}}
        for blocks, items in (
            (True, [chain("input", **HOOK | {"policy": "drop"})]),
            (True, [chain("input", **HOOK), chain("zones"), rule("input", jump),
                    rule("zones", {"reject": {"type": "icmpx", "expr": "admin-prohibited"}})]),
            (True, [chain("input", **HOOK),
                    rule("input", {"xt": {"type": "target", "name": "REJECT"}})]),
            (False, []),
            (False, [chain("input", **HOOK), rule("input", banned, {"accept": None})]),
            (False, [chain("forward", **HOOK | {"hook": "forward", "policy": "drop"})]),
            (False, [chain("f2b-chain", table="f2b-table", **HOOK),
                     rule("f2b-chain", banned, drop, table="f2b-table")]),
        ):
            with self.subTest(items=items):
                self.assertEqual(linux.nft_blocks(nft(*items)), blocks)

    def state(self, outputs, which=None):
        def read(*args):
            if args[0] not in outputs:
                raise ActionError(f"{args[0]} could not run")
            return outputs[args[0]]
        with mock.patch.object(linux, "_read", read), \
                mock.patch.object(linux.os.path, "exists", return_value=False), \
                mock.patch.object(linux.shutil, "which", return_value=which):
            return linux.attempt(linux._firewall, [22])

    def test_state(self):
        self.assertEqual(self.state({"ufw": "Status: inactive", "iptables-save": ORACLE})[0], "other")
        self.assertEqual(self.state({"iptables-save": ORACLE})[0], "other")
        self.assertEqual(self.state({"iptables-save": DOCKER})[0], "missing")
        self.assertEqual(self.state({"ufw": "Status: inactive", "nft": nft()})[0], "inactive")
        self.assertIsNone(self.state({"ufw": "Status: inactive"}))
        # nft is there but failed: iptables-save alone would miss its rules.
        self.assertIsNone(self.state({"iptables-save": DOCKER}, which="/usr/sbin/nft"))

    def test_not_reported_as_no_firewall(self):
        for state in ("other", None):
            report = scan(ufw=state, allowed=[])
            self.assertIsNone(find(report, "nix.firewall"))
            self.assertTrue(any(x.startswith("Firewall") for x in report.unchecked))


ADDED = "Added user rules (see 'ufw status' for running firewall):"
DEFAULTS = 'IPV6=yes\n\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n'


class FirewallLockout(unittest.TestCase):
    def test_doubts(self):  # [ufw]
        ok = (ADDED + "\n(None)\n", DEFAULTS, "198.51.100.135", [51820])
        with mock.patch.object(linux.ipaddress.IPv4Address, "is_global", True):  # a test address
            self.assertEqual(linux.firewall_doubts(*ok), [])
        self.assertEqual(linux.firewall_doubts(ok[0], DEFAULTS, "", [51820]), [])
        self.assertEqual(linux.firewall_doubts(ok[0], DEFAULTS, "192.168.1.4", []), [])
        for bad in ((ADDED + "\nufw deny 22/tcp\n", DEFAULTS, "", []),
                    (ok[0], DEFAULTS.replace("yes", "no"), "", []),
                    (ok[0], DEFAULTS.replace("DROP", "ACCEPT"), "", []),
                    (ok[0], DEFAULTS, "10.8.0.2", [51820]), (ok[0], DEFAULTS, "100.64.0.3", [41641])):
            with self.subTest(bad=bad):
                self.assertEqual(len(linux.firewall_doubts(*bad)), 1)

    def test_only_offered_when_ssh_stays_open(self):
        facts = {"ufw": "inactive", "listening": [{"port": 2222, "process": "systemd"},
                                                  {"port": 6379, "process": "redis-server"}]}
        good = find(scan(**facts, ssh_port=2222, firewall_doubts=[], udp=[51820]), "nix.firewall")
        self.assertEqual(good.action["args"], {"on": True, "allow": [2222]})
        self.assertIn("51820", good.warning)
        for bad in ({"ssh_port": 22, "firewall_doubts": []}, {"ssh_port": None, "firewall_doubts": []},
                    {"ssh_port": 2222, "firewall_doubts": ["An old rule."]}, {"ssh_port": 2222},
                    # sshd is set to a port nothing listens on yet, so ufw would block it.
                    {"ssh_port": 2222, "firewall_doubts": [], "ssh": {"port": "2222 2200"}}):
            with self.subTest(bad=bad):
                finding = find(scan(**facts | bad), "nix.firewall")
                self.assertIsNone(finding.action)
                # The steps must never say to turn it on before SSH is allowed.
                self.assertLess(finding.detail.index("ufw allow"), finding.detail.index("ufw enable"))

    def test_ssh_on_a_risky_port_is_kept_open(self):
        report = scan(ufw="inactive", listening=[{"port": 21, "process": "sshd"}], ssh_port=21,
                      firewall_doubts=[])
        self.assertEqual(find(report, "nix.firewall").action["args"]["allow"], [21])


class SshProof(unittest.TestCase):
    """The proof that the owner is signed in with a key that will still work next time."""

    def test_sign_in(self):  # [ssh-log]
        def read(log):
            return linux.parse_sign_in(log, "198.51.100.135", "23154")
        self.assertEqual(read(SIGN_IN), ("fred", PRINT))
        password = "Accepted password for fred from 198.51.100.135 port 23154 ssh2\n"
        for log in ("", password, SIGN_IN + password, SIGN_IN.replace("23154", "2315"),
                    SIGN_IN.replace("198.51.100.135", "198.51.100.13"),
                    "Failed password for invalid user " + SIGN_IN,
                    SIGN_IN.replace("publickey", "hostbased"),
                    SIGN_IN.replace("ED25519 ", "ED25519-CERT ").strip()
                    + " ID edcba (serial 2) CA ED25519 SHA256:gWVwY8yPO4sYuxDDIOxPi9uNAwGJO4K7\n",
                    "Accepted publickey for fred from 198.51.100.135 port 23154 ssh2\n"):
            with self.subTest(log=log):
                self.assertIsNone(read(log))

    def test_key_file(self):
        self.assertTrue(linux.has_key("# mine\n" + KEY, PRINT))
        cloud = ('no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo \'Please '
                 'login as the user \\"ubuntu\\" rather than the user \\"root\\".\';echo;sleep 10;'
                 'exit 142" ')  # [cloud]
        for text in ("", "\n", "#" + KEY, "ssh-ed25519 AAAA other\n", cloud + KEY,
                     'expiry-time="20270101" ' + KEY, 'from="198.51.100.135" ' + KEY):
            with self.subTest(text=text):
                self.assertFalse(linux.has_key(text, PRINT))

    def key_user(self, folder, log=SIGN_IN, where=".ssh/authorized_keys .ssh/authorized_keys2"):
        with mock.patch.object(linux, "_read", return_value=log), \
                mock.patch.object(linux.os.path, "expanduser", return_value=folder):
            return linux._key_user(SESSION, {"authorizedkeysfile": where})

    def test_key_must_still_be_in_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertIsNone(self.key_user(folder))
            Path(folder, ".ssh").mkdir()
            Path(folder, ".ssh", "authorized_keys").write_text("")
            self.assertIsNone(self.key_user(folder))
            Path(folder, ".ssh", "authorized_keys2").write_text(KEY)
            self.assertEqual(self.key_user(folder), "fred")
            Path(folder, "Keys").mkdir()
            Path(folder, "Keys", "fred").write_text(KEY)
            self.assertEqual(self.key_user(folder, where="%h/Keys/%u"), "fred")
            self.assertIsNone(self.key_user(folder, where="none"))


class SshLockout(unittest.TestCase):
    IDS = {"nix.ssh_root": ("PermitRootLogin", "prohibit-password"),
           "nix.ssh_password": ("PasswordAuthentication", "no"),
           "nix.ssh_empty": ("PermitEmptyPasswords", "no")}

    def fixes(self, ssh=None, **facts):
        report = scan(ssh=LINUX["ssh"] | (ssh or {}), **facts)
        return {i for i in self.IDS if find(report, i).action}

    def test_settings(self):  # [sshd-T]
        ssh = linux.parse_ssh("port 22\nport 2222\nlistenaddress [::]:22\npermitrootlogin "
                              "without-password\nauthorizedkeysfile .ssh/authorized_keys /Keys/%u\n")
        self.assertEqual(ssh["port"], "22 2222")
        self.assertEqual(ssh["authorizedkeysfile"], ".ssh/authorized_keys /Keys/%u")

    def test_offered_with_a_proven_key(self):
        for who in ({"user_key": True, "root_key": False}, {"user_key": False, "root_key": True}):
            report = scan(**who)
            for finding_id, (setting, value) in self.IDS.items():
                self.assertEqual(find(report, finding_id).action["args"],
                                 {"setting": setting, "value": value})

    def test_not_offered_in_doubt(self):
        self.assertEqual(self.fixes(), set(self.IDS))
        self.assertEqual(self.fixes(user_key=False), set())
        self.assertEqual(self.fixes(ssh_match=True), set())
        self.assertEqual(self.fixes({"pubkeyauthentication": "no"}), set())
        self.assertEqual(self.fixes({"authenticationmethods": "password publickey"}), set())

    def test_root_key_is_no_use_if_root_cannot_sign_in(self):
        for value in ("no", "forced-commands-only"):
            report = scan(ssh=LINUX["ssh"] | {"permitrootlogin": value}, user_key=False, root_key=True)
            self.assertIsNone(find(report, "nix.ssh_password").action)

    def test_pam_can_still_ask_for_passwords(self):
        pam = {"passwordauthentication": "no", "kbdinteractiveauthentication": "yes", "usepam": "yes"}
        finding = find(scan(ssh=LINUX["ssh"] | pam), "nix.ssh_password")
        self.assertIn("KbdInteractiveAuthentication", finding.detail)
        self.assertIsNone(finding.action)
        # With both on, turning one off would not close it.
        both = scan(ssh=LINUX["ssh"] | pam | {"passwordauthentication": "yes"})
        self.assertIsNone(find(both, "nix.ssh_password").action)
        self.assertIsNone(find(scan(ssh=pam | {"usepam": "no"}), "nix.ssh_password"))

    def test_password_with_a_key_is_not_a_way_in(self):
        report = scan(ssh=LINUX["ssh"] | {"authenticationmethods": "publickey,password"})
        self.assertFalse([f for f in report.findings if f.id in self.IDS])

    def test_match_rules_are_reported_as_not_checked(self):
        self.assertIn("SSH rules for particular users (Match blocks)", scan(ssh_match=True).unchecked)


class Accounts(unittest.TestCase):
    def test_uid0(self):
        self.assertEqual(linux.parse_uid0(
            "root:x:0:0:root:/root:/bin/bash\nsync:x:4:65534:sync:/bin:/bin/sync\n"
            "operator:x:11:0:operator:/root:/sbin/nologin\nbackup2:x:0:0::/root:/bin/sh\n"),
            ["backup2"])

    def test_nopasswd(self):  # [sudoers]
        for text, names in (
            ("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL", []),
            ("ubuntu ALL=(ALL) NOPASSWD:ALL", ["ubuntu"]),
            ("%wheel ALL = (root) NOPASSWD: SETENV: ALL", ["%wheel"]),
            ("# bob ALL=(ALL) NOPASSWD: ALL\nroot ALL=(ALL) NOPASSWD: ALL", []),
            ("#1000 ALL=(ALL) NOPASSWD: ALL # me", ["#1000"]),
            ("ann, bob ALL=(ALL) NOPASSWD: ALL", ["ann", "bob"]),
            ("User_Alias OPS = ann, bob : WEB = cat\nOPS ALL=NOPASSWD: ALL", ["ann", "bob"]),
            ("Cmnd_Alias ANY = ALL\nann ALL=(ALL) NOPASSWD: ANY", ["ann"]),
            ("ann ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL", []),
            ("ann ALL=(ALL) NOPASSWD: /bin/ls, ALL", ["ann"]),
            ("ann ALL=(ALL) NOPASSWD: /bin/ls ALL", []),
            ("ann ALL=(postgres) NOPASSWD: ALL", []),
            ("ann ALL=(ALL) \\\n  NOPASSWD: ALL", ["ann"]),
            ("Defaults !authenticate\nann ALL=(ALL) ALL", ["ann"]),
            ("Defaults:ann !authenticate\nann ALL=(ALL) ALL\nbob ALL=(ALL) ALL", ["ann"]),
        ):
            with self.subTest(text=text):
                self.assertEqual(linux.parse_nopasswd(text), names)

    def test_included_files(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "d").mkdir()
            Path(folder, "sudoers").write_text(
                '@includedir d\n#include extra\n# See "@include" for more\n')
            Path(folder, "extra").write_text("eve ALL=(ALL) NOPASSWD: ALL\n")
            for name in ("90-cloud-init-users", "old.bak", "old~"):
                Path(folder, "d", name).write_text(f"{name[:3]} ALL=(ALL) NOPASSWD:ALL\n")
            text = linux.read_sudoers(Path(folder, "sudoers"))
            self.assertEqual(linux.parse_nopasswd(text), ["90-", "eve"])
            Path(folder, "extra").write_text("@include extra\n")
            with self.assertRaises(OSError):
                linux.read_sudoers(Path(folder, "sudoers"))


class Tasks(unittest.TestCase):
    def test_root_apps(self):
        text = """    1 root     /sbin/init
  701 root     /usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers
  802 root     node /srv/bot/index.js --token abc
  803 root     /usr/bin/python3 /usr/local/bin/panel
  804 www-data php /srv/site/run.php
  805 root     bun run bot.ts
  806 root     python3 -c print(1)
  807 root     node /app/in-docker.js
"""
        self.assertEqual(linux.parse_root_apps(text, lambda pid: pid == "807"), [
            "bun bot.ts", "node /srv/bot/index.js", "python3 (a command, not a file)",
            "python3 /usr/local/bin/panel"])

    def test_the_scan_does_not_report_itself(self):
        line = "{} root python3 -m ironloop scan"
        self.assertEqual(linux.parse_root_apps(line.format(os.getpid())), [])
        self.assertEqual(linux.parse_root_apps(line.format(os.getpid() + 1)), ["python3 ironloop"])

    def test_writable(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(os.path.realpath(folder), "cron.d", "task.d", "backup")
            path.parent.mkdir(parents=True)
            path.write_text("")
            real, modes = Path.stat, {path: 0o101666}  # Windows cannot store Linux permissions

            def fake(self, **options):
                if self in modes:
                    return mock.Mock(st_mode=modes[self])
                return real(self, **options)
            with mock.patch.object(Path, "stat", fake):
                found = linux._writable([Path(folder, "cron.d")])
        self.assertIn({"path": str(path), "mode": 0o666}, found)

    def test_writable_fix(self):
        def action(path, mode):
            return find(scan(writable=[{"path": path, "mode": mode}]), f"nix.writable:{path}").action
        self.assertEqual(action("/etc/cron.d/x", 0o666)["args"]["mode"], 0o664)
        self.assertIsNone(action("/srv/app/linked.service", 0o666))


class Updates(unittest.TestCase):
    def test_apt(self):  # [apt]
        count, apps = linux.parse_apt(
            "Listing...\n"
            "openssh-client/jammy-updates 1:8.9p1-3ubuntu0.4 amd64 "
            "[upgradable from: 1:8.9p1-3ubuntu0.3]\n"
            "libssl3/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 "
            "[upgradable from: 3.0.2-0ubuntu1.14]\n"
            "docker-ce/jammy 5:27.0 amd64 [upgradable from: 5:26.0]\n")
        self.assertEqual((count, [a["name"] for a in apps]), (1, ["libssl3", "docker-ce"]))
        self.assertEqual(linux.parse_apt("Listing... Done\n"), (0, []))
        with self.assertRaises(ValueError):  # Japanese has no colon to look for
            linux.parse_apt("libssl3/jammy-security 3.0.2 amd64 [3.0.1 からアップグレード可]\n")

    def test_old_package_lists_are_not_good_news(self):
        with mock.patch.object(linux, "_read", return_value="Listing...\n"):
            with mock.patch.object(Path, "glob", return_value=iter([])):
                self.assertIsNone(linux.attempt(linux._apt))
            for age, result in ((linux.STALE + 60, None), (60, (0, []))):
                item = mock.Mock()
                item.stat.return_value.st_mtime = linux.time.time() - age
                with mock.patch.object(Path, "glob", return_value=iter([item])):
                    self.assertEqual(linux.attempt(linux._apt), result)

    def test_installed_is_not_the_same_as_on(self):
        on = 'APT::Periodic "";\nAPT::Periodic::Unattended-Upgrade "1";\n'
        self.assertTrue(linux.parse_auto_updates(on))
        self.assertFalse(linux.parse_auto_updates(on.replace('"1"', '"0"')))
        self.assertFalse(linux.parse_auto_updates(on + 'APT::Periodic::Enable "0";\n'))
        self.assertFalse(linux.parse_auto_updates("APT::Architecture \"amd64\";\n"))


class WholeServer(unittest.TestCase):
    def collect(self, outputs=None, session=None):
        def read(*args):
            if args[0] not in (outputs or {}):
                raise ActionError(f"{args[0]} could not run")
            return outputs[args[0]]
        with mock.patch.object(linux, "_read", read), \
                mock.patch.object(linux, "_text", side_effect=FileNotFoundError), \
                mock.patch.object(linux, "_writable", side_effect=PermissionError), \
                mock.patch.object(linux, "_session", return_value=session or []):
            return linux.LinuxHost().collect()

    def test_no_tools_at_all(self):
        """Fedora, Arch and Alpine lack some of these. Nothing crashes or counts as safe."""
        facts = self.collect()
        for name in ("listening", "ufw", "udp", "ssh", "ssh_port", "firewall_doubts", "uid0",
                     "nopasswd", "writable", "root_apps", "security_updates", "apps",
                     "auto_updates"):
            self.assertIsNone(facts[name], name)
        self.assertTrue(facts["ssh_match"])
        report = checks.run("linux", facts)
        self.assertEqual(report.findings, [])
        self.assertEqual(len(report.unchecked), 10)

    def test_ssh_port_is_the_one_in_use(self):
        sshd = {"sshd": "port 22\n"}
        self.assertEqual(self.collect(sshd)["ssh_port"], 22)
        self.assertEqual(self.collect(sshd, SESSION[:3] + ["2222"])["ssh_port"], 2222)
        self.assertIsNone(self.collect({"sshd": "port 22\nport 2222\n"})["ssh_port"])
        # [privsep] sshd -T fails, and the port must stay unknown without a session.
        self.assertIsNone(self.collect({})["ssh_port"])

    def test_session_is_found_behind_sudo(self):
        proc = {"self": (b"SUDO_USER=fred\0", "PPid:\t50\n"),
                "50": (b"PATH=/bin\0SSH_CONNECTION=198.51.100.135 23154 203.0.113.9 22\0", "")}
        with mock.patch.object(Path, "read_bytes", lambda p: proc[p.parent.name][0]), \
                mock.patch.object(linux, "_text", lambda p: proc[p.parent.name][1]):
            self.assertEqual(linux._session(), SESSION)

    def test_changes_need_root(self):
        with mock.patch.object(linux.os, "geteuid", return_value=0, create=True):
            linux.LinuxHost().ready({})
        with mock.patch.object(linux.os, "geteuid", return_value=1000, create=True), \
                self.assertRaises(ActionError):
            linux.LinuxHost().ready({})


class LockoutSwitchTest(unittest.TestCase):
    """SSH and firewall fixes stay off on a real server until its owner asks for them."""

    def kinds(self, **extra):
        report = checks.run("linux", LINUX | extra, INTEL)
        return len(report.findings), {f.action["kind"] for f in report.findings if f.action}

    def test_risky_fixes_become_steps(self):
        count, offered = self.kinds(server_fixes=True)
        self.assertTrue(offered & set(linux.LOCKOUT_RISK))
        self.assertEqual(self.kinds(server_fixes=False),
                         (count, offered - set(linux.LOCKOUT_RISK)))

    def test_a_real_server_starts_with_them_off(self):
        self.assertFalse(linux.LinuxHost().server_fixes)


if __name__ == "__main__":
    unittest.main()
