"""Free domain availability (DNS + Official RDAP) and Wayback history/spam verification."""

from __future__ import annotations

import asyncio
import html
import re
from dataclasses import dataclass

import aiohttp
import dns.asyncresolver
import dns.exception
import dns.resolver

USER_AGENT = "ExpiredGoodDomainsBot/1.0 (+https://github.com/stackwalker-wtf/expired-good-domains)"

RDAP_ENDPOINTS = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
}

SPAM_PATTERNS = re.compile(
    r"(?i)\b("
    r"casino|poker|slot\s*gacor|gacor|sbobet|togel|judi|bola\s*online|jackpot|roulette|blackjack|"
    r"baccarat|betting|sportsbook|wager|lottery|lotto|bingo|gambl(?:e|ing)|maxwin|slot\s*online|"
    r"situs\s+judi|daftar\s+slot|link\s+vào|trang\s+chủ|nhà\s+cái|cá\s+cược|nổ\s+hũ|xổ\s+số|đá\s+gà|bắn\s+cá|"
    r"porn|porno|xxx|escort|erotic|fetish|milf|hentai|camgirl|adult\s*video|sex\s*chat|nude\s*girl|"
    r"viagra|cialis|levitra|kamagra|tramadol|xanax|buy\s*cheap\s*pills|online\s*pharmacy|"
    r"magic\s+mushrooms?|psilocybin|shrooms?|buy\s+weed|thc\s+gummies|kratom|"
    r"payday\s*loan|essay\s*writing\s*service|buy\s*essays|cheap\s*replicas|cheap\s*sneakers|"
    r"ua\s*cheap\s*sneakers|replica\s*watches|replica\s*shoes|counterfeit|"
    r"crack\s+software|cracks|full\s+version\s+software|serial\s+key|license\s+key|"
    r"crack\s*download|patch\s*free\s*download|keygen|warez|free\s*hack|cheat\s*code|hack\s*tool|"
    r"portable\s+gratis|descargar\s+gratis|telecharger\s+gratuit"
    r")\b|"
    r"(菠菜|博彩|娱乐城|澳门威尼斯|威尼斯人|葡京|时时彩|六合彩|棋牌|开奖|下注|投注|赌博|彩票网|"
    r"色情|成人视频|裸聊|约炮|外围女|激情视频|国产av|日本av|免费av|オンラインカジノ|パチンコ|アダルト)"
)

PARKED_PATTERNS = re.compile(
    r"(?i)("
    r"domain\s+(?:is\s+)?for\s+sale|website\s+is\s+for\s+sale|buy\s+this\s+domain|"
    r"this\s+(?:domain|website)\s+(?:may\s+be|is)\s+for\s+sale|\bis\s+for\s+sale\b|"
    r"domain\s+(?:has\s+)?expired|domain\s+name\s+(?:\S+\s+)?is\s+for\s+sale|"
    r"inquire\s+about\s+this\s+domain|is\s+almost\s+here!|"
    r"hugedomains|sedoparking|sedo\s+domain|afternic|dan\.com|bodis\.com|"
    r"parkingcrew|godaddy\s+domain|parked\s+free|coming\s+soon\s*[-|]\s*future\s+home|"
    r"default\s+web\s+site\s+page|website\s+coming\s+soon|account\s+suspended|"
    r"cgi-sys/suspendedpage|apache2\s+ubuntu\s+default|welcome\s+to\s+nginx|"
    r"iis\s+windows\s+server|under\s+construction"
    r")"
)

PLACEHOLDER_TITLE_RE = re.compile(
    r"(?i)^("
    r"loading\.{0,3}|one\s+moment,?\s+please\.{0,3}|just\s+a\s+moment\.{0,3}|"
    r"please\s+wait\.{0,3}|redirecting\.{0,3}|coming\s+soon\.{0,3}|"
    r"home|index|index\s+of\s*/?|untitled(\s+document|\s+page)?|"
    r"404(\s+not\s+found)?|page\s+not\s+found|403\s+forbidden|access\s+denied|"
    r"502\s+bad\s+gateway|error|welcome|.*site\s+disabled.*|.*account\s+suspended.*|"
    r"https?://\S+|www\.\S+"
    r")$"
)

NON_WESTERN_CHARSET_RE = re.compile(
    r"(?i)charset\s*=\s*[\"']?(shift[_-]?jis|euc[_-]?jp|iso-2022-jp|gb2312|gbk|gb18030|big5|euc[_-]?kr|windows-1251|koi8-r|tis-620|windows-874)"
)

TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
META_DESC_RE = re.compile(
    r'(?is)<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']|'
    r'<meta[^>]+content=["\'](.*?)["\'][^>]+name=["\']description["\']'
)
NON_LATIN_SCRIPT_RE = re.compile(
    r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0400-\u04ff\u0600-\u06ff\u0e00-\u0e7f\u1ea0-\u1ef9]"
)


@dataclass
class WaybackResult:
    ok: bool
    reason: str
    first_year: int | None = None
    last_year: int | None = None
    active_years: int = 0
    html_snapshots: int = 0
    redirect_ratio: float = 0.0
    archive_title: str = ""


async def filter_dns_dead(domains: list[str], concurrency: int = 120) -> list[str]:
    """Return domains whose authoritative NS lookup via public resolvers returns NXDOMAIN."""
    if not domains:
        return []

    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4"]
    resolver.timeout = 2.5
    resolver.lifetime = 4.0

    sem = asyncio.Semaphore(concurrency)
    dead: list[str] = []

    async def check_one(domain: str) -> None:
        async with sem:
            try:
                await resolver.resolve(domain, "NS")
            except dns.resolver.NXDOMAIN:
                dead.append(domain)
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, Exception):
                # NoAnswer / timeout does NOT prove unregistered; stay conservative
                pass

    await asyncio.gather(*(check_one(d) for d in domains))
    return dead


async def check_rdap_status(
    session: aiohttp.ClientSession,
    domain: str,
    sem: asyncio.Semaphore,
) -> str:
    """Verify domain registration directly against official Verisign / PIR RDAP.

    Returns 'available' (HTTP 404), 'registered' (HTTP 200), or 'unknown'.
    """
    tld = domain.rsplit(".", 1)[-1]
    base = RDAP_ENDPOINTS.get(tld)
    if not base:
        return "unknown"

    url = f"{base}{domain}"
    delay = 1.0
    async with sem:
        for attempt in range(3):
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 404:
                        return "available"
                    if resp.status == 200:
                        return "registered"
                    if resp.status in (429, 500, 502, 503, 504) and attempt < 2:
                        await asyncio.sleep(delay)
                        delay *= 2.0
                        continue
                    return "unknown"
            except Exception:
                if attempt < 2:
                    await asyncio.sleep(delay)
                    delay *= 2.0
                    continue
                return "unknown"
    return "unknown"


async def batch_check_rdap(
    session: aiohttp.ClientSession,
    domains: list[str],
    concurrency: int = 8,
) -> dict[str, str]:
    """Batch-verify domains via official RDAP."""
    sem = asyncio.Semaphore(concurrency)
    results: dict[str, str] = {}

    async def worker(d: str) -> None:
        results[d] = await check_rdap_status(session, d, sem)

    await asyncio.gather(*(worker(d) for d in domains))
    return results


def _clean_text(raw: str) -> str:
    txt = html.unescape(raw or "").replace("\xa0", " ")
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:140]


def _has_non_western_text(text: str) -> bool:
    if not text:
        return False
    # Reject if >= 3 CJK / Japanese / Korean / Cyrillic / Arabic / Thai characters appear
    if len(NON_LATIN_SCRIPT_RE.findall(text)) >= 3:
        return True
    # Reject garbled Shift-JIS / GBK mojibake decoded with replacement chars or stray combining marks
    if text.count("\ufffd") >= 3:
        return True
    if len(re.findall(r"[\u0180-\u024f\u0300-\u036f\u10a0-\u10ff]", text)) >= 3:
        return True
    return False


def is_placeholder_title(title: str, domain: str) -> bool:
    t = (title or "").strip()
    if not t:
        return True
    if PLACEHOLDER_TITLE_RE.match(t):
        return True
    if t.lower().strip(" .:-/") == domain.lower():
        return True
    return False


async def _fetch_snapshot_meta(
    session: aiohttp.ClientSession,
    timestamp: str,
    original_url: str,
) -> tuple[str, str, bool] | None:
    """Fetch first 24 KB of an archived HTML page and return (title, description, non_western_charset)."""
    wb_url = f"https://web.archive.org/web/{timestamp}id_/{original_url}"
    try:
        async with session.get(wb_url, timeout=aiohttp.ClientTimeout(total=9)) as resp:
            if resp.status != 200:
                return None
            raw = await resp.content.read(24_576)
            text = raw.decode("utf-8", errors="replace")
    except Exception:
        return None

    non_western_charset = bool(NON_WESTERN_CHARSET_RE.search(text[:2048]))
    m_title = TITLE_RE.search(text)
    title = _clean_text(m_title.group(1)) if m_title else ""
    m_desc = META_DESC_RE.search(text)
    desc = _clean_text((m_desc.group(1) or m_desc.group(2)) if m_desc else "")
    return title, desc, non_western_charset


async def vet_wayback(
    session: aiohttp.ClientSession,
    domain: str,
    sem: asyncio.Semaphore,
    min_snapshots: int = 2,
) -> WaybackResult:
    """Inspect Wayback Machine CDX history + sample archived HTML to filter spam/parked/301 traps."""
    cdx_url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={domain}&output=json"
        "&fl=timestamp,statuscode,mimetype,original"
        "&collapse=timestamp:6&limit=100"
    )
    async with sem:
        rows = None
        delay = 1.5
        for attempt in range(3):
            try:
                async with session.get(cdx_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status == 200:
                        rows = await resp.json(content_type=None)
                        break
                    if resp.status in (429, 500, 502, 503, 504) and attempt < 2:
                        await asyncio.sleep(delay)
                        delay *= 2.0
                        continue
                    return WaybackResult(False, f"cdx_http_{resp.status}")
            except Exception:
                if attempt < 2:
                    await asyncio.sleep(delay)
                    delay *= 2.0
                    continue
                return WaybackResult(False, "cdx_timeout")

        if not rows or len(rows) <= 1:
            return WaybackResult(False, "no_history")

        records = rows[1:]
        total = len(records)
        redirects = 0
        html_ok: list[tuple[str, str]] = []
        years: set[int] = set()

        for rec in records:
            if len(rec) < 4:
                continue
            ts, status, mime, orig = rec[0], str(rec[1]), str(rec[2]).lower(), rec[3]
            if status in ("301", "302", "307", "308"):
                redirects += 1
            elif status == "200" and "html" in mime:
                html_ok.append((ts, orig))
                try:
                    years.add(int(ts[:4]))
                except ValueError:
                    pass

        redirect_ratio = redirects / total if total else 0.0
        if len(html_ok) < min_snapshots or not years:
            return WaybackResult(False, "too_few_html_snapshots", html_snapshots=len(html_ok))
        if redirect_ratio > 0.72:
            return WaybackResult(False, "redirect_spam", redirect_ratio=round(redirect_ratio, 2))

        # Sample up to 3 captures: latest (catches recent hijack/spam), mid-life, and early (real original title)
        samples = [html_ok[-1]]
        if len(html_ok) >= 4:
            samples.append(html_ok[len(html_ok) // 2])
            samples.append(html_ok[len(html_ok) // 4])
        elif len(html_ok) >= 2:
            samples.append(html_ok[0])

        clean_titles: list[str] = []
        all_parked = True
        fetched_any = False

        for ts, orig in samples:
            meta = await _fetch_snapshot_meta(session, ts, orig)
            await asyncio.sleep(0.1)
            if meta is None:
                continue
            fetched_any = True
            title, desc, non_western_charset = meta
            combined = f"{title} {desc}".strip()

            if non_western_charset or _has_non_western_text(title) or _has_non_western_text(desc):
                return WaybackResult(False, "non_latin_takeover")
            if SPAM_PATTERNS.search(combined):
                return WaybackResult(False, "spam_content")
            if not combined or PARKED_PATTERNS.search(combined):
                continue

            all_parked = False
            if not is_placeholder_title(title, domain):
                clean_titles.append(title)
            elif desc and not is_placeholder_title(desc, domain):
                clean_titles.append(desc)

        if fetched_any and all_parked:
            return WaybackResult(False, "parked_only")

        # Prefer an earlier clean title (more likely the genuine original site before expiration)
        best_title = clean_titles[-1] if clean_titles else ""
        return WaybackResult(
            ok=True,
            reason="clean",
            first_year=min(years),
            last_year=max(years),
            active_years=len(years),
            html_snapshots=len(html_ok),
            redirect_ratio=round(redirect_ratio, 2),
            archive_title=best_title,
        )
