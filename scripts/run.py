#!/usr/bin/env python3
"""Main automated pipeline for Expired Good Domains (100% free, zero-secret, GitHub Actions)."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import aiohttp

from sources import (
    Candidate,
    USER_AGENT,
    fetch_snapnames_deleting,
    get_cc_schedule,
    stream_common_crawl,
)
from verify import (
    PARKED_PATTERNS,
    SPAM_PATTERNS,
    _has_non_western_text,
    batch_check_rdap,
    filter_dns_dead,
    is_placeholder_title,
    vet_wayback,
)
from words import EnglishWordSplitter

ROOT = Path(__file__).resolve().parent.parent
WORDLIST_PATH = ROOT / "data" / "wordlist.txt"
SITE_SRC_DIR = ROOT / "site"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def compute_score(
    tld: str,
    sld_len: int,
    cc_rank: int | None,
    active_years: int,
    html_snapshots: int,
) -> int:
    """Compute transparent 0-100 quality score from web link rank, history, and brevity."""
    # 1. Web Authority (0-50)
    if cc_rank is not None and cc_rank > 0:
        # Smooth log scale: 100k -> ~48, 1M -> ~38, 5M -> ~29, 15M -> ~21
        log_r = math.log10(max(cc_rank, 10_000))
        auth_pts = max(10.0, min(50.0, 50.0 - (log_r - 4.7) * 11.5))
    else:
        auth_pts = 12.0

    # 2. Historical Depth (0-30)
    year_pts = min(18.0, active_years * 3.0)
    snap_pts = min(12.0, math.log2(max(html_snapshots, 1) + 1) * 2.4)

    # 3. Domain Form (0-20)
    tld_pts = {"com": 8.0, "org": 6.0, "net": 4.0}.get(tld, 4.0)
    if sld_len <= 8:
        len_pts = 12.0
    elif sld_len <= 10:
        len_pts = 9.0
    elif sld_len <= 12:
        len_pts = 6.0
    else:
        len_pts = 3.0

    return int(round(min(100.0, auth_pts + year_pts + snap_pts + tld_pts + len_pts)))


async def run_pipeline(args: argparse.Namespace) -> None:
    state_dir = Path(args.state_dir)
    out_dir = Path(args.out_dir)

    domains_path = state_dir / "domains.json"
    state_path = state_dir / "state.json"

    existing_payload = load_json(domains_path, {"meta": {}, "domains": []})
    existing_domains: dict[str, dict] = {
        item["domain"]: item for item in existing_payload.get("domains", []) if "domain" in item
    }

    state = load_json(
        state_path,
        {
            "cc_slice_idx": 0,
            "pending_drops": {},
            "recent_rejected": {},
            "stats": {
                "total_runs": 0,
                "total_scanned": 0,
                "total_removed_taken": 0,
                "last_run_at": None,
            },
        },
    )

    today = datetime.now(timezone.utc).date()
    today_iso = today.isoformat()
    cutoff_90d = (today - timedelta(days=90)).isoformat()
    cutoff_14d = (today - timedelta(days=14)).isoformat()

    # Prune stale rejected & pending entries
    recent_rejected: dict[str, str] = {
        d: dt for d, dt in state.get("recent_rejected", {}).items() if dt >= cutoff_90d
    }
    pending_drops: dict[str, dict] = {
        d: info
        for d, info in state.get("pending_drops", {}).items()
        if info.get("check_after", "9999-99-99") >= cutoff_14d
    }

    splitter = EnglishWordSplitter(WORDLIST_PATH)
    print(f"[init] loaded wordlist: {len(splitter.rank)} common English words")
    print(f"[init] existing published domains: {len(existing_domains)}")

    # ------------------------------------------------------------------
    # 0. POLICY PRUNE: drop any previously published domains that fail tighter wordlist/spam rules
    # ------------------------------------------------------------------
    pruned_policy = 0
    for d in list(existing_domains.keys()):
        item = existing_domains[d]
        sld = d.rsplit(".", 1)[0]
        words = splitter.split(sld)
        title = item.get("archive_title") or ""
        if (
            not words
            or SPAM_PATTERNS.search(title)
            or PARKED_PATTERNS.search(title)
            or _has_non_western_text(title)
        ):
            existing_domains.pop(d, None)
            recent_rejected[d] = today_iso
            pruned_policy += 1
            continue
        item["words"] = list(words)
        item["word_count"] = len(words)
        if is_placeholder_title(title, d):
            item["archive_title"] = ""
    if pruned_policy:
        print(f"[init] pruned {pruned_policy} previously published domains under stricter quality rules")

    connector = aiohttp.TCPConnector(limit=50)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"}

    removed_this_run = 0
    added_this_run = 0
    scanned_this_run = 0

    async with aiohttp.ClientSession(connector=connector, headers=headers) as session:
        # ------------------------------------------------------------------
        # 1. FRESHNESS PASS: re-verify all currently published domains via RDAP
        # ------------------------------------------------------------------
        if existing_domains:
            print(f"[freshness] re-checking {len(existing_domains)} published domains via official RDAP...")
            rdap_statuses = await batch_check_rdap(session, list(existing_domains.keys()), concurrency=8)
            now_iso = utc_now_iso()
            for d, status in rdap_statuses.items():
                if status == "registered":
                    existing_domains.pop(d, None)
                    removed_this_run += 1
                    print(f"  [removed-taken] {d}")
                elif status == "available":
                    existing_domains[d]["last_verified_at"] = now_iso
            print(f"[freshness] removed {removed_this_run} taken domains; {len(existing_domains)} remain")

        # ------------------------------------------------------------------
        # 2. COLLECT CANDIDATES (Common Crawl slices + due SnapNames drops)
        # ------------------------------------------------------------------
        candidates: dict[str, Candidate] = {}

        # 2a. Due SnapNames drops (queued >=2 days ago so drop-catchers already passed)
        due_drops = [
            d for d, info in pending_drops.items() if info.get("check_after", "9999-99-99") <= today_iso
        ]
        for d in due_drops:
            info = pending_drops.pop(d)
            if d in existing_domains or d in recent_rejected:
                continue
            candidates[d] = Candidate(
                domain=d,
                tld=info["tld"],
                words=info["words"],
                source="snapnames-drop",
            )
        print(f"[sources] due delayed drops ready to check: {len(due_drops)}")

        # 2b. Fetch today's SnapNames deleting list into pending queue for future runs
        if not args.skip_snapnames:
            try:
                new_drops = fetch_snapnames_deleting(splitter, max_items=2_500)
                queued = 0
                for item in new_drops:
                    d = item["domain"]
                    if d not in pending_drops and d not in existing_domains and d not in recent_rejected:
                        pending_drops[d] = item
                        queued += 1
                print(f"[sources] SnapNames fetched {len(new_drops)} English candidates, queued {queued} new")
            except Exception as exc:
                print(f"[sources] SnapNames fetch failed (non-fatal): {exc}", file=sys.stderr)

        # 2c. Stream Common Crawl historical domain-rank slices
        schedule = get_cc_schedule()
        slice_idx = int(state.get("cc_slice_idx", 0)) % len(schedule)
        slices_to_run = max(1, args.cc_slices_per_run)

        for _ in range(slices_to_run):
            graph, start_r, end_r = schedule[slice_idx]
            print(f"[sources] streaming Common Crawl {graph} ranks {start_r:,}..{end_r:,}...")
            slice_count = 0
            try:
                for cand in stream_common_crawl(
                    graph,
                    start_r,
                    end_r,
                    splitter,
                    max_candidates=args.max_cc_candidates,
                ):
                    if cand.domain in existing_domains or cand.domain in recent_rejected:
                        continue
                    prev = candidates.get(cand.domain)
                    if prev is None or (
                        cand.cc_rank is not None
                        and (prev.cc_rank is None or cand.cc_rank < prev.cc_rank)
                    ):
                        candidates[cand.domain] = cand
                    slice_count += 1
                print(f"[sources]   matched {slice_count} clean 1-2 English word com/net/org candidates")
            except Exception as exc:
                print(f"[sources] Common Crawl slice failed (non-fatal): {exc}", file=sys.stderr)
            slice_idx = (slice_idx + 1) % len(schedule)

        state["cc_slice_idx"] = slice_idx

        # Sort candidates: highest Common Crawl authority first
        ordered = sorted(
            candidates.values(),
            key=lambda c: (c.cc_rank is None, c.cc_rank or 999_999_999, len(c.domain)),
        )
        scanned_this_run = len(ordered)
        print(f"[verify] total unique candidates to DNS-check: {scanned_this_run}")

        # ------------------------------------------------------------------
        # 3. FAST ASYNC DNS NS CHECK (eliminates ~95%+ active/parked domains)
        # ------------------------------------------------------------------
        dns_dead = await filter_dns_dead([c.domain for c in ordered], concurrency=140)
        dead_set = set(dns_dead)
        dead_cands = [c for c in ordered if c.domain in dead_set]
        print(f"[verify] DNS NXDOMAIN candidates: {len(dead_cands)} / {scanned_this_run}")

        # ------------------------------------------------------------------
        # 4. AUTHORITATIVE RDAP CONFIRMATION (100% official registry check)
        # ------------------------------------------------------------------
        rdap_batch = dead_cands[: args.max_rdap]
        rdap_results = await batch_check_rdap(session, [c.domain for c in rdap_batch], concurrency=8)
        available_cands = [c for c in rdap_batch if rdap_results.get(c.domain) == "available"]
        print(f"[verify] RDAP confirmed truly available (non-premium): {len(available_cands)} / {len(rdap_batch)}")

        # ------------------------------------------------------------------
        # 5. WAYBACK HISTORY & ANTI-SPAM HYGIENE VETTING
        # ------------------------------------------------------------------
        wb_batch = available_cands[: args.max_wayback]
        wb_sem = asyncio.Semaphore(6)
        reject_reasons: dict[str, int] = {}

        async def vet_one(cand: Candidate) -> tuple[Candidate, object]:
            min_snaps = 2 if cand.cc_rank is not None else 3
            res = await vet_wayback(session, cand.domain, wb_sem, min_snapshots=min_snaps)
            return cand, res

        vetted = await asyncio.gather(*(vet_one(c) for c in wb_batch))
        now_iso = utc_now_iso()

        for cand, wb in vetted:
            if not wb.ok:
                reject_reasons[wb.reason] = reject_reasons.get(wb.reason, 0) + 1
                # Remember hard rejections so we don't waste Wayback calls next run
                if wb.reason in ("spam_content", "non_latin_takeover", "parked_only", "redirect_spam", "no_history"):
                    recent_rejected[cand.domain] = today_iso
                continue

            sld = cand.domain.rsplit(".", 1)[0]
            score = compute_score(
                tld=cand.tld,
                sld_len=len(sld),
                cc_rank=cand.cc_rank,
                active_years=wb.active_years,
                html_snapshots=wb.html_snapshots,
            )
            existing_domains[cand.domain] = {
                "domain": cand.domain,
                "tld": cand.tld,
                "length": len(sld),
                "words": cand.words,
                "word_count": len(cand.words),
                "score": score,
                "cc_rank": cand.cc_rank,
                "cc_graph": cand.cc_graph,
                "source": cand.source,
                "first_year": wb.first_year,
                "last_year": wb.last_year,
                "active_years": wb.active_years,
                "html_snapshots": wb.html_snapshots,
                "archive_title": wb.archive_title,
                "found_at": now_iso,
                "last_verified_at": now_iso,
            }
            added_this_run += 1
            print(
                f"  [ADDED] {cand.domain:20s} ({'+'.join(cand.words):16s}) "
                f"score={score:2d} cc_rank={str(cand.cc_rank):>9s} "
                f"hist={wb.first_year}-{wb.last_year}({wb.html_snapshots}) "
                f"title={wb.archive_title[:45]!r}"
            )

        print(f"[vet] added {added_this_run} clean domains; rejections: {reject_reasons}")

    # ------------------------------------------------------------------
    # 6. SAVE UPDATED STATE & PUBLISH STATIC SITE OUTPUT
    # ------------------------------------------------------------------
    stats = state.get("stats", {})
    stats["total_runs"] = int(stats.get("total_runs", 0)) + 1
    stats["total_scanned"] = int(stats.get("total_scanned", 0)) + scanned_this_run
    stats["total_removed_taken"] = int(stats.get("total_removed_taken", 0)) + removed_this_run
    stats["last_run_at"] = utc_now_iso()

    sorted_domains = sorted(
        existing_domains.values(),
        key=lambda x: (-x.get("score", 0), x.get("cc_rank") or 999_999_999, x.get("length", 99)),
    )

    # Keep top 2,500 cleanest available domains to keep public JSON snappy (<1 MB)
    sorted_domains = sorted_domains[:2_500]

    domains_payload = {
        "meta": {
            "updated_at": stats["last_run_at"],
            "total_available": len(sorted_domains),
            "added_last_run": added_this_run,
            "removed_taken_last_run": removed_this_run,
            "total_removed_taken": stats["total_removed_taken"],
            "total_scanned": stats["total_scanned"],
            "total_runs": stats["total_runs"],
        },
        "domains": sorted_domains,
    }

    state["pending_drops"] = pending_drops
    state["recent_rejected"] = recent_rejected
    state["stats"] = stats

    save_json(domains_path, domains_payload)
    save_json(state_path, state)

    # Assemble static site for GitHub Pages
    if out_dir.exists():
        shutil.rmtree(out_dir)
    shutil.copytree(SITE_SRC_DIR, out_dir)
    save_json(out_dir / "data" / "domains.json", domains_payload)

    print(
        f"[done] published {len(sorted_domains)} verified available domains "
        f"(+{added_this_run} added, -{removed_this_run} taken) -> {out_dir}"
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Discover and verify expired 1-2 English word com/net/org domains.")
    p.add_argument("--state-dir", default="state-data", help="Directory holding persistent domains.json & state.json")
    p.add_argument("--out-dir", default="dist", help="Output directory for assembled GitHub Pages static site")
    p.add_argument("--cc-slices-per-run", type=int, default=1, help="Number of Common Crawl rank slices per run")
    p.add_argument("--max-cc-candidates", type=int, default=15_000, help="Max Common Crawl English candidates per slice")
    p.add_argument("--max-rdap", type=int, default=600, help="Max DNS-dead candidates to verify via RDAP per run")
    p.add_argument("--max-wayback", type=int, default=160, help="Max RDAP-available domains to vet via Wayback per run")
    p.add_argument("--skip-snapnames", action="store_true", help="Skip fetching SnapNames daily list")
    return p.parse_args(argv)


if __name__ == "__main__":
    asyncio.run(run_pipeline(parse_args(sys.argv[1:])))
