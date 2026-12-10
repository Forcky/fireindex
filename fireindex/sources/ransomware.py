"""Signal 2, Ransomware tempo: leak-site victim posts from the ransomware.live PRO API.

Source: Ransomware.live (credited in the gauge footer, as their terms require).

We list victims month by month (`GET /victims/?year=YYYY&month=M`) for every
month the 90-day baseline touches, then bucket each victim by when it was
discovered on the leak site (falling back to its attack/published date).
Australian victims count double (config: ransomware.home_multiplier).
"""
import logging
import time
from datetime import timedelta

from .common import Item, SourceError, SourceResult, count_in, http_get, parse_ts

log = logging.getLogger(__name__)
BASE = "https://api-pro.ransomware.live"
DATE_FIELDS = ("discovered", "published", "attackdate")
PAGE_LIMIT = 200
MAX_PAGES = 100


def _records(payload):
    """The API wraps lists in an envelope ({"victims": [...]}); accept a bare list too."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("victims", "data", "results", "items"):
            if isinstance(payload.get(key), list):
                return payload[key]
    raise SourceError("ransomware.live: unexpected JSON shape")


def parse(records):
    """-> de-duplicated list of dicts with ts (UTC), country, name, group."""
    out, seen = [], set()
    for r in records:
        if not isinstance(r, dict):
            continue
        ts = None
        for f in DATE_FIELDS:
            ts = parse_ts(r.get(f))
            if ts:
                break
        if ts is None:
            continue
        name = r.get("victim") or r.get("post_title") or ""
        group = r.get("group") or r.get("group_name") or ""
        key = r.get("id") or (name.lower(), group.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "ts": ts,
            "country": str(r.get("country") or "").strip().upper(),
            "name": name,
            "group": group,
        })
    return out


def compute(victims, current, baseline, cfg):
    rcfg = cfg["ransomware"]
    home, mult = rcfg["home_country"].upper(), rcfg["home_multiplier"]
    ts = [v["ts"] for v in victims]
    w = [mult if v["country"] == home else 1 for v in victims]
    now = [v for v in victims if current.contains(v["ts"])]
    now.sort(key=lambda v: v["ts"], reverse=True)
    home_now = [v for v in now if v["country"] == home]
    return SourceResult(
        raw=count_in(ts, current, w),
        baseline=[count_in(ts, win, w) for win in baseline],
        items=[Item(f"{v['name']} ({v['group']})") for v in home_now],
        extra={"posts": len(now), "home": len(home_now), "home_country": home},
    )


def months_between(start, end):
    y, m = start.year, start.month
    while (y, m) <= (end.year, end.month):
        yield y, m
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)


def fetch(current, baseline, cfg, env):
    key = env.get("RANSOMWARE_LIVE_API_KEY")
    if not key:
        raise SourceError("ransomware.live: RANSOMWARE_LIVE_API_KEY not set")
    headers = {"X-API-KEY": key, "Accept": "application/json"}
    earliest = min(w.start for w in baseline + [current]) - timedelta(days=1)
    records = []
    for year, month in months_between(earliest, current.end):
        offset = 0
        for _ in range(MAX_PAGES):
            params = {"year": year, "month": month, "limit": PAGE_LIMIT}
            if offset:
                params["offset"] = offset
            resp = http_get(f"{BASE}/victims/", params=params, headers=headers,
                            http_cfg=cfg["http"], name="ransomware.live")
            try:
                payload = resp.json()
            except ValueError as e:
                raise SourceError("ransomware.live: response wasn't JSON") from e
            page = _records(payload)
            records.extend(page)
            nxt = payload.get("next_offset") if isinstance(payload, dict) else None
            if not nxt or not page:
                break
            offset = nxt
            time.sleep(0.5)
    log.info("ransomware.live: %d records fetched", len(records))
    return compute(parse(records), current, baseline, cfg)
