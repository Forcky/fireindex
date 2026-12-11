"""Signal 3, Local alarm: ASD's ACSC alerts and advisories (RSS).

Both feeds are merged and de-duplicated by link. There's too little RSS history
for a baseline, so scoring uses the fixed rule in config.yaml (acsc section).
"""
import feedparser

from .common import Item, SourceError, SourceResult, http_get, parse_ts

FEEDS = {
    "alert": "https://www.cyber.gov.au/rss/alerts",
    "advisory": "https://www.cyber.gov.au/rss/advisories",
}


def parse(feeds):
    """feeds: {kind: raw RSS bytes} -> list of dicts with ts, title, link, kind."""
    out, seen = [], set()
    for kind, raw in feeds.items():
        parsed = feedparser.parse(raw)
        if parsed.bozo and not parsed.entries:
            raise SourceError(f"ACSC: couldn't parse {kind} feed")
        for e in parsed.entries:
            link = (e.get("link") or "").strip()
            key = link.rstrip("/").lower() or e.get("id") or e.get("title")
            if key in seen:
                continue
            seen.add(key)
            ts = parse_ts(e.get("published") or e.get("updated"))
            if ts is None:
                continue
            out.append({"ts": ts, "title": (e.get("title") or "").strip(), "link": link, "kind": kind})
    return out


def compute(entries, current):
    now = sorted((e for e in entries if current.contains(e["ts"])), key=lambda e: e["ts"], reverse=True)
    items = [Item(e["title"], e["link"], e["kind"]) for e in now]
    return SourceResult(raw=len(now), baseline=None, items=items)


def fetch(current, baseline, cfg, env):
    raw = {}
    for kind, url in FEEDS.items():
        # cyber.gov.au blocks GitHub Actions runners, so fail fast rather than retry
        http_cfg = {**cfg["http"], **cfg["acsc"].get("http", {})}
        raw[kind] = http_get(url, http_cfg=http_cfg, name=f"ACSC {kind}").content
    return compute(parse(raw), current)
