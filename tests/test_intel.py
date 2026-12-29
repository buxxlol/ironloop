import gzip
import http.client
import json
import os
import tempfile
import time
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from ironloop import checks, intel
from ironloop.model import Report

KEV = json.dumps({"vulnerabilities": [
    {"vendorProject": "RARLAB", "product": "WinRAR", "cveID": "CVE-1", "dateAdded": "2025-01-01"},
    {"vendorProject": "RARLAB", "product": "WinRAR", "cveID": "CVE-2", "dateAdded": "2025-02-01"},
]}).encode()
EPSS = gzip.compress(b"#model_version:v1,score_date:2025-01-01\ncve,epss,percentile\n"
                     b"CVE-1,0.5,0.9\nCVE-2,0.25,0.8\n")


def flaw(vendor, product, added="2024-01-01", epss=0.1):
    return {"vendor": vendor, "product": product, "cve": "x", "added": added, "epss": epss}


class Matching(unittest.TestCase):
    def count(self, vendor, product, *names):
        found = intel.Intel([flaw(vendor, n) for n in names]).product(vendor, product)
        return found["count"] if found else 0

    def test_name_anywhere_in_the_product(self):
        self.assertEqual(self.count("Adobe", "Acrobat", "Acrobat and Reader", "Reader and Acrobat",
                                    "Flash Player"), 2)
        self.assertEqual(self.count("Redis", "Redis", "Debian-specific Redis Servers"), 1)

    def test_other_products_that_start_the_same(self):
        self.assertEqual(self.count("PHP", "PHP", "PHPMailer", "PHP"), 1)
        self.assertEqual(self.count("RARLAB", "WinRAR", "UnRAR"), 0)

    def test_part_of_a_name(self):
        self.assertEqual(self.count("Google", "Chrom", "Chromium V8", "Chrome", "Pixel"), 2)
        self.assertEqual(self.count("Notepad++", "Notepad++", "Notepad++"), 1)

    def test_vendor_must_match(self):
        self.assertIsNone(intel.Intel([flaw("Other", "WinRAR")]).product("RARLAB", "WinRAR"))

    def test_only_a_newly_listed_flaw_is_urgent(self):
        app = [{"id": "RARLab.WinRAR", "name": "WinRAR", "installed": "1", "available": "2"}]
        for days, severity, boost in ((59, 3, 0.9), (61, 2, 0.0)):
            added = (date.today() - timedelta(days)).isoformat()
            report = Report()
            checks.find_apps(app, report, intel.Intel([flaw("RARLAB", "WinRAR", added, 0.9)]))
            found = report.findings[0]
            self.assertEqual((found.severity, found.boost), (severity, boost))
            self.assertEqual("EPSS" in found.detail, severity == 3)

    def test_epss_comes_from_the_newest_flaws(self):
        flaws = [flaw("A", "B", f"2024-01-0{day}", 0.1) for day in range(2, 7)]
        found = intel.Intel(flaws + [flaw("A", "B", "2024-01-01", 0.9)]).product("a", "b")
        self.assertEqual(found, {"count": 6, "latest": "2024-01-06", "epss": 0.1, "new": False})


class Loading(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cache = Path(folder.name, "new", "exploits.json")

    def save(self, text, age=0):
        self.cache.parent.mkdir(exist_ok=True)
        self.cache.write_text(text, encoding="utf-8")
        os.utime(self.cache, (time.time() - age,) * 2)

    def load(self, *answers):
        """Each answer is what one download returns, or the error it raises."""
        with mock.patch.object(intel, "_download", side_effect=answers) as self.download:
            return intel.load(self.cache)

    def test_first_download(self):
        self.assertEqual(self.load(KEV, EPSS).product("RARLAB", "WinRAR"),
                         {"count": 2, "latest": "2025-02-01", "epss": 0.5, "new": False})
        self.assertIsNotNone(self.load())  # and now from the copy, without downloading

    def test_offline(self):
        self.assertIsNone(self.load(OSError()))
        self.save(json.dumps([flaw("A", "B")]), age=90 * intel.DAY)
        self.assertEqual(self.load(OSError()).flaws, [flaw("A", "B")])
        self.assertEqual(self.download.call_count, 1)

    def test_damaged_copy_is_downloaded_again_at_once(self):
        for text in ("", "[{", "[]", "{}", "[1]", '[{"vendor": "A"}]', "null",
                     json.dumps([flaw("A", "B", epss="high")])):
            with self.subTest(text):
                self.save(text)
                self.assertEqual(len(self.load(KEV, EPSS).flaws), 2)
                self.save(text)
                self.assertIsNone(self.load(OSError()))

    def test_copy_dated_in_the_future_is_refreshed(self):
        self.save(json.dumps([flaw("A", "B")]), age=-90 * intel.DAY)
        self.assertEqual(len(self.load(KEV, EPSS).flaws), 2)

    def test_bad_downloads_keep_the_old_copy(self):
        empty = b'{"vulnerabilities": []}'
        for answers in ((b"<html>sign in to the wifi</html>", EPSS), (KEV, EPSS[:-20]), (KEV, b"x"),
                        (http.client.IncompleteRead(b""),), (b"[]", EPSS), (empty, EPSS)):
            with self.subTest(answers[0]):
                self.save(json.dumps([flaw("A", "B")]), age=2 * intel.DAY)
                self.assertEqual(self.load(*answers).flaws, [flaw("A", "B")])


if __name__ == "__main__":
    unittest.main()
