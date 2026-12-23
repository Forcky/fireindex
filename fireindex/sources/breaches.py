"""Signal 5, Aussie breaches: Australian data breaches from the IronSights tracker RSS.

https://ironsights.com.au/australian-data-breach-tracker (best-effort list kept
by IronSights; each entry credits its own source).

Each item's pubDate is a calendar date (00:00 GMT) when the entry was added, so
we bucket by date like KEV: an entry counts if its date is on or after the
window's start date and on or before its end date (Australia/Sydney).

Breaches are weighted by impact, not just counted (config: breaches section):
- size points from the "Affected" text: the people/record counts are summed
  and mapped through size_points (e.g. 5 million customers -> 5 points);
  "Not disclosed" gets undisclosed_points
- x sensitive_multiplier if the description mentions sensitive data
  (identity documents, Medicare, health, card or bank details, TFN...)
- x claimed_multiplier while the breach is only an attacker's claim
- a breach affecting mega_people or more sets the signal to 10.

The feed only holds the last ~60 entries, which can be less than a week's worth,
so fetch() adds the bot's own record of earlier ones (breach_log.py). The baseline
uses only the rolling windows that start once that record is complete. Windows
before that would be undercounted and drag the baseline down.
"""
import re
from datetime import date
from zoneinfo import ZoneInfo

import feedparser

from .. import breach_log
from .common import Item, SourceError, SourceResult, http_get

URL = "https://ironsights.com.au/australian-data-breach-tracker/feed.xml"
SYDNEY = ZoneInfo("Australia/Sydney")
STATUS_SUFFIX = re.compile(r"\s+[—–-]\s+(confirmed|investigating|claimed|resolved)\s*$", re.I)


PEOPLE = r"(?:customers?|staff|people|records?|members?|patients?|users?|individuals?|accounts?|clients?|employees?|students?|Australians?|residents?|policyholders?)"
COUNT = re.compile(
    r"(\d+(?:[.,]\d+)*)\s*(million|m\b|k\b|thousand)?\s*(?:\+\s*)?(?:current and former\s+|former\s+|current\s+|of\s+|customer\s+|staff\s+|patient\s+|member\s+)*" + PEOPLE,
    re.I)


def affected_people(text):
    """People/record count from an "Affected" string. None if none found.

    Counts within one clause are added ("5 million customers and 335,000 staff").
    Clauses split by ";" are alternative figures for the same data (company
    figure; attacker's claim), so the largest clause wins rather than adding up.
    """
    clauses = (text or "").split(";")
    # "Total not disclosed; card details of 53 patients": the count is only a subset
    if any(re.match(r"\s*(total\s+)?(not disclosed|undisclosed|unknown)", c, re.I) for c in clauses):
        return None
    best = None
    for clause in clauses:
        n = _clause_people(clause)
        if n is not None and (best is None or n > best):
            best = n
    return best


def _clause_people(text):
    total, found = 0, False
    for num, unit, in ((m.group(1), (m.group(2) or "").lower()) for m in COUNT.finditer(text or "")):
        try:
            n = float(num.replace(",", ""))
        except ValueError:
            continue
        if unit in ("million", "m"):
            n *= 1_000_000
        elif unit in ("k", "thousand"):
            n *= 1_000
        total += n
        found = True
    return int(total) if found else None


def _field(desc, name):
    m = re.search(name + r"\s*:\s*(.+?)(?:\s+·|\n|$)", desc or "", re.I)
    return m.group(1).strip() if m else ""


NEGATION = re.compile(r"\b(not|no|never|without|nor|wasn't|weren't|isn't|aren't|none)\b", re.I)
SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")


def sensitive_hits(description, bcfg, org=""):
    """Sensitive keywords found in the description, ignoring sentences that deny
    them ("card details were not accessed"). Keywords match at the start of a
    word, so "bank" finds "banking" but not "Medibank"."""
    text = re.sub(r"<[^>]+>", " ", description or "")
    text = text.split("Sector:")[0]  # the metadata line isn't about the data taken
    if org:  # "Estia Health" or "4Cyte Pathology" says nothing about the data taken
        base = re.sub(r"\s*\(.*?\)", "", org).strip()
        for name in {org, base}:
            if name:
                text = re.sub(re.escape(name), " ", text, flags=re.I)
    hits = []
    for sentence in SENTENCE.split(text):
        if NEGATION.search(sentence):
            continue
        for kw in bcfg["sensitive_keywords"]:
            if kw not in hits and re.search(r"\b" + re.escape(kw), sentence, re.I):
                hits.append(kw)
    return hits


def is_sensitive(description, bcfg, org=""):
    return bool(sensitive_hits(description, bcfg, org))


def sensitive(entry, bcfg):
    """Recorded entries carry the answer; live ones are judged from their description."""
    if "sensitive" in entry:
        return entry["sensitive"]
    return is_sensitive(entry["description"], bcfg, entry.get("org", ""))


def impact(entry, bcfg):
    """Points for one breach."""
    people = entry["people"]
    if people is None:
        pts = float(bcfg["undisclosed_points"])
    else:
        pts = 0.0
        for threshold, p in bcfg["size_points"]:
            if people >= threshold:
                pts = float(p)
    if sensitive(entry, bcfg):
        pts *= bcfg["sensitive_multiplier"]
    if entry["status"] == "claimed":
        pts *= bcfg["claimed_multiplier"]
    return pts


def parse(raw):
    """raw RSS bytes -> list of dicts with date, org, status, sector."""
    parsed = feedparser.parse(raw)
    if parsed.bozo and not parsed.entries:
        raise SourceError("breaches: couldn't parse feed")
    out, seen = [], set()
    for e in parsed.entries:
        key = e.get("id") or e.get("title")
        if key in seen:
            continue
        seen.add(key)
        t = e.get("published_parsed") or e.get("updated_parsed")
        if not t:
            continue
        title = (e.get("title") or "").strip()
        m = STATUS_SUFFIX.search(title)
        cats = [c.get("term", "") for c in e.get("tags", [])]
        desc = e.get("description") or e.get("summary") or ""
        affected = _field(desc, "Affected") or desc
        out.append({
            "id": key,
            "people": affected_people(affected),
            "description": desc,
            "date": date(t.tm_year, t.tm_mon, t.tm_mday),
            "org": STATUS_SUFFIX.sub("", title),
            "status": (m.group(1).lower() if m else ""),
            "sector": cats[0] if cats else "",
            "link": e.get("link") or "",
        })
    return out


def _dates(window):
    return window.start.astimezone(SYDNEY).date(), window.end.astimezone(SYDNEY).date()


def entries_in(entries, window):
    start, end = _dates(window)
    return [e for e in entries if start <= e["date"] <= end]


def compute(entries, current, baseline, cfg, covered_from=None):
    """covered_from: first date `entries` is complete for (default: the oldest entry)."""
    bcfg = cfg.get("breaches", {})
    if not entries:
        raise SourceError("breaches: feed has no entries")
    oldest = covered_from or min(e["date"] for e in entries)
    covered = [w for w in baseline if _dates(w)[0] >= oldest]
    if len(covered) < bcfg.get("min_baseline_windows", 14):
        raise SourceError(f"breaches: only {len(covered)} baseline windows covered by history since {oldest}")
    pts = lambda es: round(sum(impact(e, bcfg) for e in es), 2)
    now = entries_in(entries, current)
    # Biggest first so the caption names the ones that matter
    now.sort(key=lambda e: (impact(e, bcfg), e["people"] or 0), reverse=True)
    people = sum(e["people"] or 0 for e in now)
    mega = [e for e in now if (e["people"] or 0) >= bcfg["mega_people"]]
    return SourceResult(
        raw=pts(now),
        baseline=[pts(entries_in(entries, w)) for w in covered],
        items=[Item(e["org"]) for e in now],
        extra={"breaches": len(now), "people": people, "mega": len(mega),
               "baseline_windows": len(covered), "since": oldest.isoformat()},
    )


def fetch(current, baseline, cfg, env):
    resp = http_get(URL, http_cfg=cfg["http"], name="breaches")
    log = breach_log.merge(breach_log.load(), parse(resp.content), cfg["breaches"])
    return compute(breach_log.entries_of(log), current, baseline, cfg, breach_log.covered_from(log))
