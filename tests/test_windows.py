import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ironloop import checks, practice, windows
from ironloop.model import Report
from ironloop.windows import _unquoted, parse_rule, parse_winget, reachable

PUBLIC, PRIVATE = 4, 2
ON = {"Domain": True, "Private": True, "Public": True}


def program(port=8000, name="app", exe="C:\\App\\app.exe", services=()):
    return {"port": port, "process": name, "exe": exe, "services": list(services)}


def rule(extra, action="Allow"):
    return f"v2.33|Action={action}|Active=TRUE|Dir=In|{extra}|Name=Example|"


def gets_in(item, *rules, active=PUBLIC, firewall=ON, inbound=None):
    parsed = [r for r in map(parse_rule, rules) if r]
    return reachable(item, firewall, inbound or {}, parsed, active)


APP = "App=C:\\App\\app.exe"
SVCHOST = "App=%SystemRoot%\\system32\\svchost.exe"


class Firewall(unittest.TestCase):
    def test_nothing_gets_in_without_a_rule(self):
        self.assertFalse(gets_in(program()))

    def test_program_rule(self):
        self.assertTrue(gets_in(program(), rule(f"Protocol=6|{APP}")))
        self.assertFalse(gets_in(program(exe="C:\\Other\\app.exe"), rule(f"Protocol=6|{APP}")))

    def test_block_wins_over_allow(self):
        self.assertFalse(gets_in(program(), rule(f"Protocol=6|{APP}"), rule("LPort=8000", "Block")))

    def test_block_for_some_devices_only_does_not_close_the_port(self):
        for limit in ("RA4=10.0.0.9", "RPort=80", "IFType=Wireless", "RA42=Ply2Renders"):
            with self.subTest(limit):
                self.assertTrue(gets_in(program(), rule(APP), rule(f"LPort=8000|{limit}", "Block")))

    def test_only_the_active_network_type_counts(self):
        home = rule(f"Profile=Domain|Profile=Private|{APP}")
        self.assertFalse(gets_in(program(), home, active=PUBLIC))
        self.assertTrue(gets_in(program(), home, active=PRIVATE))

    def test_block_on_one_network_does_not_cover_another_in_use(self):
        rules = rule(APP), rule(f"Profile=Public|{APP}", "Block")
        self.assertTrue(gets_in(program(), *rules, active=PUBLIC | PRIVATE))

    def test_firewall_off_and_default_settings(self):
        self.assertTrue(gets_in(program(), firewall=ON | {"Public": False}))
        self.assertFalse(gets_in(program(), firewall=ON | {"Private": False}))
        self.assertTrue(gets_in(program(), inbound={"Public": "all"}))
        self.assertFalse(gets_in(program(), rule(APP), inbound={"Public": "none"}))

    def test_ports(self):
        ports = rule("Protocol=6|LPort=554|LPort2_10=8000-8010|LPort2_20=IPHTTPSIn")
        for port, expected in ((554, True), (8005, True), (8011, False), (443, False)):
            with self.subTest(port):
                self.assertEqual(gets_in(program(port), ports), expected)

    def test_named_port_for_windows_rpc(self):
        item = program(135, "svchost", None, ["RpcSs"])
        self.assertTrue(gets_in(item, rule(f"LPort=RPC-EPMap|{SVCHOST}|Svc=RpcSs")))
        self.assertFalse(gets_in(item, rule(f"LPort=RPC|{SVCHOST}|Svc=RpcSs")))

    def test_udp_rule_does_not_open_tcp(self):
        self.assertFalse(gets_in(program(), rule(f"Protocol=17|{APP}")))

    def test_service_rule_only_covers_that_service(self):
        only = rule(f"Protocol=6|{SVCHOST}|Svc=dosvc")
        self.assertTrue(gets_in(program(7680, "svchost", None, ["DoSvc"]), only))
        self.assertFalse(gets_in(program(135, "svchost", None, ["RpcSs"]), only))
        self.assertFalse(gets_in(program(), rule("Svc=*")))

    def test_store_app_rule_only_covers_that_app(self):
        store = rule("PFN=Maker.Game_abc123|LUOwn=S-1-5-21-1-2-3-1001")
        inside = "C:\\Program Files\\WindowsApps\\Maker.Game_1.2.0.0_x64__abc123\\game.exe"
        self.assertFalse(gets_in(program(), store))
        self.assertFalse(gets_in(program(445, "System", None), store))
        self.assertTrue(gets_in(program(exe=inside), store))
        self.assertFalse(gets_in(program(), rule("AppPkgId=S-1-15-2-1-2-3")))

    def test_wifi_direct_rules_do_not_open_file_sharing(self):
        self.assertFalse(gets_in(program(445, "System", None),
                                 rule("Protocol=6|App=System|TTK2_27=WFDKmDriver")))

    def test_address_limits(self):
        cases = {"LocalSubnet": True, "192.168.0.0/255.255.0.0": True, "10.0.0.1-10.0.0.200": True,
                 "192.168.1.7": False, "192.168.1.7/255.255.255.255": False,
                 "10.0.0.1-10.0.0.1": False, "127.0.0.0/8": False, "Ply2Renders": False}
        for address, expected in cases.items():
            with self.subTest(address):
                self.assertEqual(gets_in(program(), rule(f"RA4={address}|{APP}")), expected)

    def test_program_whose_path_windows_hides(self):
        hidden = program(8099, "Tool", None)
        self.assertTrue(gets_in(hidden, rule("App=D:\\Tool\\tool.exe")))
        self.assertFalse(gets_in(hidden, rule("LPort=8099|App=D:\\Other\\other.exe")))


def table(headings, *apps, widths=(24, 24, 12, 12, 6), after=""):
    def row(cells):
        return "".join(c + " " * (w - sum(2 if ord(x) > 0x1100 and x != "…" else 1 for x in c))
                       for c, w in zip(cells, widths))
    return "\n".join([row(headings), "-" * sum(widths), *map(row, apps), after])


ENGLISH = ("Name", "Id", "Version", "Available", "Source")
APPS = [("Paint Thing 2", "Some.Paint", "1.0", "1.1", "winget"),
        ("Archiver", "Some.Archiver", "< 7.1", "7.13.2.1", "winget")]


class Winget(unittest.TestCase):
    def ids(self, text):
        return [(a["id"], a["installed"], a["available"]) for a in parse_winget(text)[0]]

    expected = [("Some.Paint", "1.0", "1.1"), ("Some.Archiver", "< 7.1", "7.13.2.1")]

    def test_languages(self):
        # Korean has two words in both the second and the fourth heading.
        for headings in (ENGLISH, ("Имя", "ИД", "Версия", "Доступно", "Источник"),
                         ("名前", "ID", "バージョン", "利用可能", "ソース"),
                         ("이름", "장치 ID", "버전", "사용 가능", "원본")):
            with self.subTest(headings[0]):
                self.assertEqual(self.ids(table(headings, *APPS, after="2 個の更新")), self.expected)

    def test_wide_letters_and_cut_names(self):
        text = table(ENGLISH, ("微信输入法", "Some.Input", "1.0", "1.1", "winget"),
                     ("A very long app name i…", "Some.Long", "Unknown", "2.0", "winget"),
                     ("Cafe\u0301", "Some.Cafe", "1", "2", "winget")
                     ).replace("Cafe\u0301", "Cafe\u0301 ")  # an accent takes no room of its own
        self.assertEqual([i for i, _, _ in self.ids(text)], ["Some.Input", "Some.Long", "Some.Cafe"])
        self.assertEqual(parse_winget(text)[0][0]["name"], "微信输入法")

    def test_summary_lines_are_not_apps(self):
        narrow = (8, 11, 8, 10, 6)
        text = table(ENGLISH, ("Paint", "Some.Paint", "1.0", "1.1", "winget"), widths=narrow,
                     after="1 package(s) have version numbers that cannot be determined.")
        self.assertEqual(len(self.ids(text)), 1)

    def test_apps_that_need_updating_by_name_count_too(self):
        text = (table(ENGLISH, APPS[0], after="1 upgrades available.\n\nThe following packages:\n")
                + table(ENGLISH, APPS[1]))
        self.assertEqual(self.ids(text), self.expected)

    def test_older_winget_without_a_source_column(self):
        self.assertEqual(self.ids(table(ENGLISH[:4], *(a[:4] for a in APPS))), self.expected)

    def test_no_updates(self):
        self.assertEqual(parse_winget("No packages need an update.\n"), ([], False))

    def test_what_winget_could_not_check_is_reported(self):
        failed = "Fehler beim Durchsuchen der Quelle. Ergebnisse werden nicht einbezogen: {}\n"
        hidden = "3 пакетов. Используйте параметр --include-unknown для просмотра."
        self.assertFalse(parse_winget(table(ENGLISH, *APPS))[1])
        self.assertEqual(parse_winget(failed.format("winget")), ([], True))
        apps, partial = parse_winget(failed.format("msstore") + table(ENGLISH, *APPS))
        self.assertEqual((len(apps), partial), (2, True))
        self.assertEqual(len(parse_winget(table(ENGLISH, *APPS, after=hidden))[0]), 2)
        self.assertTrue(parse_winget(table(ENGLISH, *APPS, after=hidden))[1])


def scan(**changes):
    clean = {"active": PUBLIC, "firewall": ON, "inbound": {}, "rules": [], "other_firewall": False,
             "listening": [], "smb1": False, "rdp": False, "nla": True, "guest": False,
             "shares": [], "antivirus": True, "uac": True, "autologon": False, "services": [],
             "startup": [], "update_days": 5, "apps": [], "apps_partial": False, "secrets": []}
    report = checks.run("windows", clean | changes, None)
    return [f.id for f in report.findings], report


class Findings(unittest.TestCase):
    def test_a_clean_pc(self):
        ids, report = scan()
        self.assertEqual((ids, report.unchecked), ([], []))

    def test_unread_facts_are_listed_and_never_a_finding(self):
        names = ["firewall", "rules", "listening", "smb1", "rdp", "guest", "shares", "antivirus",
                 "uac", "autologon", "services", "startup", "update_days", "apps", "secrets"]
        for name in names:
            with self.subTest(name):
                ids, report = scan(**{name: None})
                self.assertEqual((ids, len(report.unchecked)), ([], 1))

    def test_practice_facts_still_work(self):
        found = {f.check for f in checks.run("windows", practice.WINDOWS, practice.INTEL).findings}
        self.assertLessEqual({"win.port", "win.service_path", "win.startup", "win.rdp"}, found)

    def test_second_program_on_a_port_is_not_hidden_by_the_first(self):
        ids, _ = scan(listening=[program(exe="C:\\Shut\\a.exe"), program()],
                      rules=[parse_rule(rule(APP))])
        self.assertEqual(ids, ["win.port:8000"])

    def test_high_port_counts_only_when_a_rule_names_it(self):
        for text, expected in ((rule(APP), []), (rule("LPort=50000"), ["win.port:50000"])):
            self.assertEqual(scan(listening=[program(50000)], rules=[parse_rule(text)])[0], expected)

    def test_another_firewall_in_charge(self):
        ids, report = scan(other_firewall=True, firewall=dict.fromkeys(ON, False),
                           listening=[program()])
        self.assertEqual(ids, [])
        self.assertEqual(report.unchecked, ["Open ports (another firewall decides)"])

    def test_remote_desktop_with_an_unread_sign_in_check(self):
        _, report = scan(rdp=True, nla=None)
        self.assertEqual(report.findings[0].severity, 3)
        self.assertEqual(len(report.unchecked), 1)
        self.assertEqual(scan(rdp=True, nla=False)[1].findings[0].severity, 4)

    def test_share_with_special_permissions_is_fixed_by_hand(self):
        _, report = scan(shares=[{"name": "a", "everyone": "Custom"}, {"name": "b", "everyone": "Read"}])
        self.assertEqual({f.key: bool(f.action) for f in report.findings}, {"a": False, "b": True})

    def test_unquoted_path_only_matters_where_a_file_can_be_planted(self):
        service = {"name": "s", "path": "C:\\My App\\a.exe -x", "writable": False}
        for plantable, expected in ((True, 1), (None, 1), (False, 0)):
            self.assertEqual(len(scan(services=[service | {"plantable": plantable}])[0]), expected)

    def test_unquoted_path_is_split_at_the_program(self):
        self.assertEqual(_unquoted("C:\\My App\\a.exe -x").groups(), ("C:\\My App\\a.exe", " -x"))
        self.assertIsNone(_unquoted('"C:\\My App\\a.exe" -x'))
        # Quoting all of this would stop the service from starting.
        self.assertIsNone(_unquoted("C:\\App\\a.exe -run C:\\Other\\b.exe"))

    def test_unread_service_file(self):
        ids, report = scan(services=[{"name": "s", "path": "C:\\a.exe", "writable": None}])
        self.assertEqual((ids, report.unchecked), ([], ["Some service files"]))

    def test_startup(self):
        cases = {"C:\\Users\\you\\AppData\\Local\\Temp\\a.exe": 1, "%TEMP%\\a.vbs /x": 1,
                 'rundll32 "C:\\Users\\you\\Downloads\\a b.dll",Run': 1,
                 "C:\\App\\a.exe --log C:\\Windows\\Temp\\log.txt": 0, "C:\\Template\\a.exe": 0}
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(len(scan(startup=[{"name": "a", "command": text}])[0]), expected)

    def test_apps_winget_could_not_check(self):
        self.assertEqual(scan(apps_partial=True)[1].unchecked, ["Some apps winget could not check"])

    def test_collect_turns_failures_into_none(self):
        raw = {"active": 0, "rules": None}

        def fake(args, timeout):
            if args[0] == "winget":
                raise windows.ActionError("agreement not accepted")
            return json.dumps(raw)
        real, windows.command = windows.command, fake
        try:
            facts = windows.WindowsHost().collect()
            raw["rules"] = [rule(APP), rule("Protocol=17|LPort=1")]
            self.assertEqual(len(windows.WindowsHost().collect()["rules"]), 1)
        finally:
            windows.command = real
        self.assertEqual((facts["apps"], facts["rules"], facts["active"]), (None, None, 7))


# Made-up answers that take the place of the real commands while collect.ps1 runs.
STUBS = r'''
$ErrorActionPreference = 'Stop'
function Key($Values) {
    $key = [pscustomobject]@{ Values = $Values }
    $key | Add-Member ScriptMethod GetValue { param($n, $d) if ($this.Values.ContainsKey($n)) { , $this.Values[$n] } else { $d } }
    $key | Add-Member ScriptMethod GetValueNames { @($this.Values.Keys) }
    $key
}
function Get-Item {
    [CmdletBinding()] param([string]$Path)
    if ($keys.ContainsKey($Path)) { Key $keys[$Path] } else { Write-Error 'missing' }
}
function Get-ItemProperty([string]$Path) { [pscustomobject]@{ EditionID = $edition; DefaultPassword = '' } }
function Get-ChildItem { }
function Get-Process { }
function Get-LocalUser { }
function Get-NetTCPConnection { }
function Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $true } }
function Test-Path { $smb1Driver }
function Get-Service { [pscustomobject]@{ Status = $firewallService } }
function Get-SmbShare($Special) {
    if ($null -ne $Special -and -not $shares) { throw 'none found' }
    [pscustomobject]@{ Name = 'C$'; Special = $true; ShareType = 'FileSystemDirectory' }
    $shares
}
function Get-SmbShareAccess($Name) {
    $who = ([Security.Principal.SecurityIdentifier]'S-1-1-0').Translate([Security.Principal.NTAccount]).Value
    [pscustomobject]@{ AccountName = $who; AccessControlType = 'Allow'; AccessRight = 'Read' }
}
function Get-CimInstance($Namespace, $ClassName) {
    if ($ClassName -eq 'AntiVirusProduct') { $antivirus | ForEach-Object { [pscustomobject]@{ productState = $_ } } }
    if ($ClassName -eq 'FirewallProduct') { [pscustomobject]@{ productState = 0x61000 } }
}
function Get-MpComputerStatus { $defender }
$system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion'
'''
# A Windows Home PC: nothing shared, "never notify", one startup program switched off.
HOME = r'''
$edition = 'Core'; $shares = $null; $smb1Driver = $false; $firewallService = 'Running'; $antivirus = @(0x60010, 0x60100)
function Get-NetFirewallProfile {
    [pscustomobject]@{ Name = 'Public'; Enabled = 1; AllowInboundRules = 0; DefaultInboundAction = 4 }
    [pscustomobject]@{ Name = 'Private'; Enabled = 0; AllowInboundRules = 1; DefaultInboundAction = 2 }
}
$keys = @{ $system = @{ EnableLUA = 1; ConsentPromptBehaviorAdmin = 0 }; $rdp = @{ fDenyTSConnections = 0 }
    "$run\Run" = @{ On = 'on.exe'; Off = 'off.exe' }
    "$run\Explorer\StartupApproved\Run" = @{ On = [byte[]](2, 0); Off = [byte[]](3, 0) } }
'''
# A Windows Server: Defender has stepped aside, group policy turns Remote Desktop on.
SERVER = r'''
$edition = 'ServerStandard'; $smb1Driver = $true; $firewallService = 'Stopped'; $antivirus = @()
$defender = [pscustomobject]@{ AMRunningMode = 'Passive Mode'; RealTimeProtectionEnabled = $false }
$shares = @(foreach ($n in 'print$', 'Homework') { [pscustomobject]@{ Name = $n; Special = $false; ShareType = 'FileSystemDirectory' } })
$shares += [pscustomobject]@{ Name = 'Printer'; Special = $false; ShareType = 'PrintQueue' }
function Get-NetFirewallProfile { throw 'no firewall service' }
$keys = @{ $system = @{ }; $rdp = @{ fDenyTSConnections = 1 }; $rdpPolicy = @{ fDenyTSConnections = 0 } }
'''


@unittest.skipUnless(sys.platform == "win32", "needs Windows PowerShell")
class Collector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = Path(windows.__file__).with_name("collect.ps1")
        running = [subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", f"{STUBS}{world}\n& '{script}'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE) for world in (HOME, SERVER)]
        outputs = [process.communicate(timeout=60) for process in running]
        cls.home, cls.server = (json.loads(out.decode("utf-8")) for out, _ in outputs)

    def expect(self, facts, **expected):
        self.assertEqual({name: facts[name] for name in expected}, expected)

    def test_home(self):
        self.expect(self.home, shares=[], uac=False, rdp=False, smb1=False, antivirus=False,
                    firewall={"Public": True, "Private": False}, other_firewall=True,
                    inbound={"Public": "none", "Private": "all"}, listening=[],
                    startup=[{"name": "On", "command": "on.exe"}])

    def test_server(self):
        self.expect(self.server, shares=[{"name": "Homework", "everyone": "Read"}], uac=None,
                    rdp=True, nla=None, smb1=True, antivirus=None, inbound=None,
                    firewall={"Domain": False, "Private": False, "Public": False})

    def test_who_can_write_a_file(self):
        script = Path(windows.__file__).with_name("collect.ps1").read_text(encoding="utf-8")
        helper = script[script.index("$anyone ="):script.index("Get-Fact 'services'")]
        own_modules = next(x for x in script.splitlines() if x.startswith("$env:PSModulePath"))
        with tempfile.TemporaryDirectory() as folder:
            # PowerShell 7 hands its own modules down to this older one, which cannot use them.
            newer = Path(folder, "Microsoft.PowerShell.Security")
            newer.mkdir()
            (newer / "Microsoft.PowerShell.Security.psd1").write_text(
                "@{ ModuleVersion = '7.0.0.0'; PowerShellVersion = '7.0'; RootModule = 'none.dll'; "
                "CmdletsToExport = 'Get-Acl' }")
            mine = Path(folder, "mine.exe")
            mine.touch()
            # Run as administrator, a new temporary file can be closed to everyone else, so open it.
            subprocess.run(["icacls", str(mine), "/grant", "*S-1-5-32-545:(W)"], check=True,
                           capture_output=True)
            out = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 f"$ErrorActionPreference = 'Stop'\n{own_modules}\n{helper}"
                 f"Test-Writable '{mine}'; Test-Writable '{folder}\\none.exe'"],
                capture_output=True, text=True, timeout=30,
                env=os.environ | {"PSModulePath": f"{folder};{os.environ.get('PSModulePath', '')}"}).stdout
        self.assertEqual(out.split(), ["True", "False"])


if __name__ == "__main__":
    unittest.main()
