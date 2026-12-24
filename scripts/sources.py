"""Free public domain candidate sources: Common Crawl Web Graph & SnapNames Deleting List."""

from __future__ import annotations

import io
import re
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator

from words import EnglishWordSplitter

ALLOWED_TLDS = {"com", "net", "org"}
USER_AGENT = "ExpiredGoodDomainsBot/1.0 (+https://github.com/stackwalker-wtf/expired-good-domains)"

# Rotating slices across historical (~6-14 months old) and recent Common Crawl domain graphs.
# Older graphs surface aged expired domains with intact backlinks; recent graphs catch newer drops.
CC_GRAPHS = [
    "cc-main-2025-sep-oct-nov",
    "cc-main-2026-feb-mar-apr",
    "cc-main-2026-aug-sep-oct",
]

CC_RANK_SLICES = [
    (50_000, 1_500_000),
    (1_500_000, 3_500_000),
    (3_500_000, 6_000_000),
    (6_000_000, 9_500_000),
    (9_500_000, 14_000_000),
    (14_000_000, 20_000_000),
]

SNAPNAMES_URL = "https://www.snapnames.com/file_dl.sn?file=deletinglist.zip"
SLD_RE = re.compile(r"^[a-z]{5,14}$")


@dataclass
class Candidate:
    domain: str
    tld: str
    words: list[str]
    source: str
    cc_rank: int | None = None
    cc_pr: float | None = None
    cc_graph: str | None = None


def get_cc_schedule() -> list[tuple[str, int, int]]:
    """Return all (graph, start_rank, end_rank) slices in rotation order."""
    schedule: list[tuple[str, int, int]] = []
    for start_r, end_r in CC_RANK_SLICES:
        for graph in CC_GRAPHS:
            schedule.append((graph, start_r, end_r))
    return schedule


def stream_common_crawl(
    graph: str,
    start_rank: int,
    end_rank: int,
    splitter: EnglishWordSplitter,
    max_candidates: int = 12_000,
) -> Iterator[Candidate]:
    """Stream Common Crawl domain-ranks.txt.gz without saving the multi-GB archive to disk."""
    url = f"https://data.commoncrawl.org/projects/hyperlinkgraph/{graph}/domain/{graph}-domain-ranks.txt.gz"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    buf = ""
    yielded = 0

    with urllib.request.urlopen(req, timeout=60) as resp:
        while True:
            chunk = resp.read(262_144)  # 256 KB
            if not chunk:
                break
            text = dec.decompress(chunk).decode("utf-8", errors="ignore")
            buf += text
            lines = buf.split("\n")
            buf = lines.pop()

            for line in lines:
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) < 5:
                    continue
                try:
                    pos = int(parts[0])
                except ValueError:
                    continue

                if pos < start_rank:
                    continue
                if pos > end_rank:
                    return

                host_rev = parts[4].strip().lower()
                # Must be root domain: exactly "<tld>.<sld>" (no subdomains)
                dot_idx = host_rev.find(".")
                if dot_idx <= 0 or host_rev.find(".", dot_idx + 1) != -1:
                    continue
                tld = host_rev[:dot_idx]
                if tld not in ALLOWED_TLDS:
                    continue
                sld = host_rev[dot_idx + 1 :]
                if not SLD_RE.match(sld):
                    continue

                words = splitter.split(sld)
                if not words:
                    continue

                try:
                    pr_val = float(parts[3])
                except ValueError:
                    pr_val = None

                yield Candidate(
                    domain=f"{sld}.{tld}",
                    tld=tld,
                    words=list(words),
                    source="common-crawl",
                    cc_rank=pos,
                    cc_pr=pr_val,
                    cc_graph=graph,
                )
                yielded += 1
                if yielded >= max_candidates:
                    return


def fetch_snapnames_deleting(
    splitter: EnglishWordSplitter,
    max_items: int = 3_000,
) -> list[dict]:
    """Download public SnapNames deleting list and return unbid 1-2 English word com/net/org entries."""
    req = urllib.request.Request(SNAPNAMES_URL, headers={"User-Agent": USER_AGENT})
    raw = urllib.request.urlopen(req, timeout=60).read()
    zf = zipfile.ZipFile(io.BytesIO(raw))
    name = zf.namelist()[0]
    today = datetime.now(timezone.utc).date()
    default_check_after = (today + timedelta(days=2)).isoformat()

    out: list[dict] = []
    seen: set[str] = set()
    with zf.open(name) as f:
        for idx, raw_line in enumerate(f):
            if idx == 0:
                continue
            line = raw_line.decode("utf-8", errors="ignore")
            cols = [c.strip() for c in line.split("\t")]
            if len(cols) < 7:
                continue
            domain = cols[0].lower()
            if domain in seen or "." not in domain:
                continue
            parts = domain.split(".")
            if len(parts) != 2:
                continue
            sld, tld = parts
            if tld not in ALLOWED_TLDS or not SLD_RE.match(sld):
                continue

            # Skip domains that already have active auction bidders
            bidders = cols[4] if len(cols) > 4 else ""
            if bidders and bidders not in ("0", "-"):
                continue

            words = splitter.split(sld)
            if not words:
                continue

            # Parse "MM/DD/YYYY HH:MM" join-by date if available; wait 2 days post-drop
            check_after = default_check_after
            join_by = cols[2] if len(cols) > 2 else ""
            if join_by:
                try:
                    dt = datetime.strptime(join_by.split()[0], "%m/%d/%Y").date()
                    check_after = (dt + timedelta(days=2)).isoformat()
                except ValueError:
                    pass

            seen.add(domain)
            out.append({
                "domain": domain,
                "tld": tld,
                "words": list(words),
                "check_after": check_after,
            })
            if len(out) >= max_items:
                break

    return out
