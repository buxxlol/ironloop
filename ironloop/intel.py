"""Exploit data: which flaws are used in real attacks (CISA KEV) and which are likely next (EPSS).

Both lists are downloaded whole and searched here, so nobody learns which apps you have.
"""

import csv
import gzip
import http.client
import io
import json
import os
import re
import time
import urllib.request
import zlib
from datetime import date, timedelta
from pathlib import Path

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DAY = 86400
NEW = 60  # days since CISA listed a flaw. An app updated since then usually has the fix already.
RECENT = 5  # EPSS only counts for a product's newest known-exploited flaws


class Intel:
    def __init__(self, flaws: list[dict]):
        self.flaws = flaws  # {"vendor", "product", "cve", "added", "epss"}

    def product(self, vendor: str, product: str) -> dict | None:
        # Names vary: "Acrobat and Reader", "Reader and Acrobat". A capital straight after the name
        # makes it another product: PHPMailer is not PHP.
        named = re.compile(rf"(?i:\b{re.escape(product)})(?![A-Z])")
        hits = [f for f in self.flaws if f["vendor"].lower() == vendor.lower()
                and named.search(f["product"])]
        if not hits:
            return None
        hits.sort(key=lambda f: f["added"], reverse=True)
        return {"count": len(hits), "latest": hits[0]["added"],
                "new": hits[0]["added"] >= (date.today() - timedelta(NEW)).isoformat(),
                "epss": max(f["epss"] for f in hits[:RECENT])}


def _download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as reply:
        return reply.read(50_000_000)


def build(kev: bytes, epss: bytes) -> list[dict]:
    text = io.StringIO(gzip.decompress(epss).decode())
    next(text)  # a comment with the date
    scores = {row["cve"]: float(row["epss"]) for row in csv.DictReader(text)}
    return [{"vendor": v["vendorProject"], "product": v["product"], "cve": v["cveID"],
             "added": v["dateAdded"], "epss": scores.get(v["cveID"], 0.0)}
            for v in json.loads(kev)["vulnerabilities"]]


def _read(cache: Path) -> Intel | None:
    """None if the copy is missing, damaged or empty."""
    try:
        flaws = json.loads(cache.read_text(encoding="utf-8"))
        whole = all(isinstance(f[k], str) for f in flaws for k in ("vendor", "product", "added"))
        return Intel(flaws) if flaws and whole and all(0 <= f["epss"] <= 1 for f in flaws) else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def load(cache: Path) -> Intel | None:
    """Returns None when there is no usable copy at all. An old copy beats no copy."""
    saved = _read(cache)
    # A date in the future means the clock was wrong, so that copy could never look old.
    if saved and 0 <= time.time() - cache.stat().st_mtime <= DAY:
        return saved
    try:
        flaws = build(_download(KEV), _download(EPSS))
        if not flaws:
            return saved
        cache.parent.mkdir(parents=True, exist_ok=True)
        partial = cache.with_suffix(".part")
        partial.write_text(json.dumps(flaws), encoding="utf-8")
        os.replace(partial, cache)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, EOFError, zlib.error,
            http.client.HTTPException):
        return saved  # offline, or a download that broke off
    return _read(cache)
