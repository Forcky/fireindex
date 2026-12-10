"""Signal 1, Exploited in the wild: CISA Known Exploited Vulnerabilities.

`dateAdded` is a date with no time, so windows are bucketed by US Eastern
calendar date: an entry counts if it was added on or after the window's start
date (US Eastern) and on or before its end date.
"""
from datetime import date
from zoneinfo import ZoneInfo

from .common import Item, SourceError, SourceResult, http_get

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EASTERN = ZoneInfo("America/New_York")


def parse(data):
    """-> list of dicts with date, cve, vendor, product, ransomware(bool)."""
    try:
        vulns = data["vulnerabilities"]
    except (KeyError, TypeError) as e:
        raise SourceError("KEV: unexpected JSON shape") from e
    out = []
    for v in vulns:
        try:
            added = date.fromisoformat(v["dateAdded"][:10])
        except (KeyError, ValueError, TypeError):
            continue
        out.append({
            "date": added,
            "cve": v.get("cveID", ""),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "ransomware": str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
        })
    return out


def _eastern_dates(window):
    return window.start.astimezone(EASTERN).date(), window.end.astimezone(EASTERN).date()


def entries_in(entries, window):
    start, end = _eastern_dates(window)
    return [e for e in entries if start <= e["date"] <= end]


def value(entries, bonus):
    return sum(1 + (bonus if e["ransomware"] else 0) for e in entries)


def compute(entries, current, baseline, cfg):
    bonus = cfg["kev"]["ransomware_bonus"]
    now = entries_in(entries, current)
    # Newest first so the caption names the latest adds
    now.sort(key=lambda e: (e["date"], e["cve"]), reverse=True)
    items = [Item(f"{e['cve']} {e['vendor']} {e['product']}".strip()) for e in now]
    return SourceResult(
        raw=value(now, bonus),
        baseline=[value(entries_in(entries, w), bonus) for w in baseline],
        items=items,
        extra={"adds": len(now), "ransomware_linked": sum(e["ransomware"] for e in now)},
    )


def fetch(current, baseline, cfg, env):
    resp = http_get(URL, http_cfg=cfg["http"], name="KEV")
    try:
        data = resp.json()
    except ValueError as e:
        raise SourceError("KEV: response wasn't JSON") from e
    return compute(parse(data), current, baseline, cfg)
