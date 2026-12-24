"""Common Western English wordlist loader and 1-2 word domain splitter."""

from __future__ import annotations

from pathlib import Path

EXTRA_DROP = {
    "ing", "ers", "est", "ism", "ist", "ion", "ity", "ive", "ize", "ous", "ful",
    "non", "sub", "pre", "dis", "mis", "anti", "semi", "mono", "poly", "mega",
    "giga", "kilo", "milli", "micro", "nano", "nbsp", "quot", "apos",
}


class EnglishWordSplitter:
    """Splits a lowercase alphabetic SLD into 1 or 2 common English words."""

    def __init__(self, wordlist_path: Path):
        self.rank: dict[str, int] = {}
        with wordlist_path.open("r", encoding="utf-8") as f:
            for idx, line in enumerate(f):
                w = line.strip().lower()
                if w and w not in EXTRA_DROP and 3 <= len(w) <= 10 and w.isalpha():
                    self.rank.setdefault(w, idx)

    def split(self, sld: str) -> tuple[str, ...] | None:
        """Return (w1,) or (w1, w2) if sld matches 1-2 common English words, else None."""
        n = len(sld)
        if n < 5 or n > 14 or not sld.isascii() or not sld.isalpha():
            return None

        # 1-word match (5-12 chars; <=4 chars are almost always taken/premium)
        if 5 <= n <= 12 and sld in self.rank:
            return (sld,)

        # 2-word match (6-14 chars, each word 3-9 chars)
        if 6 <= n <= 14:
            best: tuple[int, tuple[str, str]] | None = None
            start = max(3, n - 9)
            end = min(9, n - 3)
            for i in range(start, end + 1):
                w1, w2 = sld[:i], sld[i:]
                if w1 == w2:
                    continue
                r1 = self.rank.get(w1)
                if r1 is None:
                    continue
                r2 = self.rank.get(w2)
                if r2 is None:
                    continue
                # Prefer higher-frequency everyday word pairs (lower combined rank)
                score = r1 + r2
                if best is None or score < best[0]:
                    best = (score, (w1, w2))
            if best is not None:
                return best[1]

        return None
