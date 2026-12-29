import base64
import json
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ironloop import checks, files, practice

LETTERS = string.ascii_letters + string.digits
rng = random.Random(7)


def rand(size: int, letters: str = LETTERS) -> str:
    return "".join(rng.choice(letters) for _ in range(size))


def bot_token(bot_id: str = "987650" + "4".zfill(12), last: int = 38) -> str:
    """Made up here, from pieces, so that no scanner takes this file for a leak."""
    first = base64.urlsafe_b64encode(bot_id.encode()).decode().rstrip("=")
    return ".".join([first, "G" + rand(5), rand(last)])


def webhook(host: str = "discord.com", path: str = "/api/webhooks/") -> str:
    return "https://" + host + path + "98765" + rand(13, string.digits) + "/" + rand(68)


def private_key(name: str = "RSA ") -> str:
    lines = "\n".join(rand(64) for _ in range(5))
    return "-----BEGIN " + name + "PRIVATE KEY-----\n" + lines + "\n-----END " + name + "PRIVATE KEY-----"


class Tokens(unittest.TestCase):
    def kinds(self, text: str) -> list[str]:
        return [kind for kind, _line in files.find(text)]

    def test_current_formats_are_found(self):
        self.assertEqual(len(webhook().rsplit("/", 1)[1]), 68)
        cases = {
            "Discord bot token": [bot_token(last=27), bot_token(last=38),
                                  *(bot_token(digit + rand(size - 1, string.digits))
                                    for digit in "189" for size in (17, 18, 19, 20))],
            "Discord webhook": [
                webhook(), webhook("discordapp.com"), webhook("canary.discord.com"),
                webhook("ptb.discord.com"), webhook(path="/api/v10/webhooks/"),
                webhook().replace("/", "\\/")],
            "GitHub token": ["gh" + kind + "_" + rand(36) for kind in "pousr"] + [
                "github" + "_pat_" + rand(22) + "_" + rand(59),
                "ghs" + "_" + "4821_" + ".".join(["ey" + rand(200), rand(200), "_-" + rand(84)])],
            "AWS key": ["AK" + "IA" + rand(16, string.ascii_uppercase + "234567"),
                        "AS" + "IA" + rand(16, string.ascii_uppercase + "234567")],
            "AI service key": [
                "sk-" + "ant-api03-" + rand(93) + "AA", "sk-" + "ant-admin01-" + rand(93) + "AA",
                "sk-" + "proj-" + rand(74) + "T3Blbk" + "FJ" + rand(74),
                "sk-" + "svcacct-" + rand(74) + "T3Blbk" + "FJ" + rand(74),
                "sk-" + rand(20) + "T3Blbk" + "FJ" + rand(20),
                "sk-" + "or-v1-" + rand(64, "0123456789abcdef")],
            "Private key": [private_key(), private_key(""), private_key("OPENSSH "),
                            private_key("ENCRYPTED "), json.dumps(private_key())],
            "Roblox login cookie": [
                "_|WARNING:-DO-NOT-SHARE-" + "THIS.--Sharing-this-will-allow-someone-to-log-in-as-you-"
                "and-to-steal-your-ROBUX-and-items.|_" + rand(300, "0123456789ABCDEF")],
        }
        self.assertEqual(set(cases), set(files.TOKENS))
        for kind, values in cases.items():
            for value in values:
                for text in (f'const x = "{value}";', f"KEY={value}\n", value):
                    with self.subTest(kind, value=value[:12]):
                        self.assertEqual(self.kinds(text), [kind])

    def test_things_that_only_look_like_tokens(self):
        docs = "MTk4NjIyNDgzNDcxOTI1MjQ4" + ".Cl2FMQ." + "ZnCjm1XVW7vRze4b7Cq4se7kKWs"
        for text in (
            docs, "Authorization: Bot " + docs,  # the example in Discord's own docs
            "M" + "x" * 23 + "." + "x" * 6 + "." + "x" * 38,
            "MTIz" + rand(20) + "." + rand(6) + "." + rand(38),  # the first part is not an ID
            "https://discord.com/api/webhooks/123456789012345678/" + "x" * 68,
            "https://discord.com/api/webhooks/ID/TOKEN",
            "AKIA" + "IOSFODNN7" + "EXAMPLE",  # the example in Amazon's docs
            "sk-loading-spinner-with-a-very-long-class-name-here",
            "sk-" + "ant-api03-your-key-goes-here-your-key-goes-here-your-key",
            "gh" + "p_" + "x" * 36,
            'if (key.startsWith("-----BEGIN ' + 'PRIVATE KEY-----")) load(key);',
            "-----BEGIN " + "PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
            'cookie.startswith("_|WARNING:-DO-NOT-SHARE-' + 'THIS")',
            "sha512-" + base64.b64encode(rng.randbytes(64)).decode(), rand(40, "0123456789abcdef"),
        ):
            with self.subTest(text[:30]):
                self.assertEqual(self.kinds(text), [])

    def test_images_and_hashes_do_not_set_it_off(self):
        image = "data:image/png;base64," + base64.b64encode(rng.randbytes(700_000)).decode()
        lock = "\n".join(f'"integrity": "sha512-{base64.b64encode(rng.randbytes(64)).decode()}"'
                         for _ in range(2000))
        web_token = ".".join(["ey" + rand(34), "ey" + rand(150), rand(43)])
        self.assertEqual(self.kinds("\n".join([image, lock, web_token])), [])

    def test_line_numbers_with_every_line_ending(self):
        for end in ("\n", "\r\n", "\r"):
            with tempfile.TemporaryDirectory() as folder:
                Path(folder, "a.js").write_bytes(end.join(["// one", "", bot_token(), ""]).encode())
                self.assertEqual(files.tokens(folder), [
                    {"kind": "Discord bot token", "path": "a.js", "line": 3}])


class Folders(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.folder, True)

    def put(self, name: str, content: str | bytes) -> Path:
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def scan(self) -> tuple[list, dict]:
        skipped = []
        found = files.tokens(str(self.folder), skipped)
        return [Path(x["path"]).as_posix() for x in found], {x["path"]: x["why"] for x in skipped}

    def test_odd_encodings(self):
        token = bot_token()
        self.put("a.json", ("\ufeff{}\n" + token).encode("utf-16"))  # PowerShell 5: echo x > file
        self.put("b.txt", token.encode("utf-16-le"))
        self.put("c.txt", b"\xef\xbb\xbf" + token.encode())
        self.put("d.txt", b"caf\xe9 \xff\n" + token.encode() + b"\xe9")
        self.assertEqual(self.scan(), (["a.json", "b.txt", "c.txt", "d.txt"], {}))
        for encoding in ("utf-8", "utf-8-sig", "utf-16"):
            self.assertEqual(files.read(self.put("e.txt", "TOKEN=1 \u0422\n".encode(encoding))),
                             "TOKEN=1 \u0422\n")

    def test_file_types_people_use(self):
        names = [".env.example", "App.tsx", "Dockerfile", "bot.env.local", "config.json", "ünï 'q' $x.py"]
        for name in names:
            self.put(name, bot_token())
        self.assertEqual(sorted(self.scan()[0]), sorted(names))

    def test_a_big_file_is_not_called_clean(self):
        self.put("data/big.json", bot_token() + " " * files.MAX_SIZE)
        found, skipped = self.scan()
        self.assertEqual(found, [])
        self.assertIn("bigger than", skipped["data/big.json"])

    def test_too_many_files_keeps_what_was_found_and_says_so(self):
        for number in range(5):
            self.put(f"{number}.txt", bot_token())
        with mock.patch.object(files, "MAX_FILES", 3):
            found, skipped = self.scan()
            self.assertEqual(found, ["0.txt", "1.txt", "2.txt"])
            self.assertEqual(list(skipped), ["3.txt"])
            with self.assertRaises(OSError):  # a caller that cannot show it must not see "clean"
                files.tokens(str(self.folder))

    def test_a_file_that_cannot_be_read(self):
        self.put("a.txt", bot_token())
        self.put("b.txt", bot_token())
        real = Path.read_bytes

        def locked(path):
            if path.name == "a.txt":
                raise PermissionError(13, "in use")
            return real(path)
        with mock.patch.object(Path, "read_bytes", locked):
            self.assertEqual(self.scan(), (["b.txt"], {"a.txt": "could not be read"}))

    def test_a_folder_that_cannot_be_read(self):
        self.put("shut/a.txt", bot_token())
        self.put("b.txt", bot_token())
        real = os.scandir

        def locked(path):
            if Path(path).name == "shut":
                raise PermissionError(13, "no", str(path))
            return real(path)
        with mock.patch("os.scandir", locked):
            self.assertEqual(self.scan(), (["b.txt"], {"shut": "could not be read"}))

    def test_a_folder_that_is_not_there_is_an_error(self):
        with self.assertRaises(OSError):
            files.tokens(str(self.folder / "typo"))

    def link(self, name: str, target: Path) -> None:
        path = self.folder / name
        if sys.platform == "win32":  # a junction needs no special rights
            subprocess.run(["cmd", "/c", "mklink", "/J", str(path), str(target)], check=True,
                           capture_output=True)
        else:
            path.symlink_to(target, True)

    def test_links(self):
        self.put("src/a.txt", bot_token())
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        self.link("src/loop", self.folder)
        self.link("shared", Path(outside))
        self.assertEqual(self.scan(), (["src/a.txt"], {"shared": "a link to somewhere else"}))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Linux only")
    def test_a_pipe_does_not_hang(self):
        os.mkfifo(self.folder / "pipe")
        self.assertEqual(self.scan(), ([], {"pipe": "not a normal file"}))

    def test_other_peoples_code_is_left_out(self):
        for name in ("node_modules/x/a.js", "myenv/lib/a.py", ".yarn/releases/a.cjs"):
            self.put(name, bot_token())
        self.put("myenv/pyvenv.cfg", "")
        self.assertEqual(self.scan(), ([], {}))

    def test_secrets_names(self):
        for name in (".env", ".env.local", ".env.production", "prod.env", ".ENV"):
            self.assertTrue(files.secrets_name(name), name)
        for name in (".env.example", ".env.sample", "example.env", ".env.template", ".envrc",
                     "next-env.d.ts", "config.env.ts", "environment.py", ".env.vault"):
            self.assertFalse(files.secrets_name(name), name)


class SkippedFilesTest(unittest.TestCase):
    """--folder must say which files it could not search, on Windows and Linux."""

    def test_skipped_files_are_listed_as_not_checked(self):
        for kind, facts in (("windows", practice.WINDOWS), ("linux", practice.LINUX)):
            report = checks.run(kind, facts | {
                "skipped": [{"path": "big\u202e.bin", "why": "over 5 MB"}]}, practice.INTEL)
            self.assertEqual(report.unchecked, ["Some files (big?.bin: over 5 MB)"])


if __name__ == "__main__":
    unittest.main()
