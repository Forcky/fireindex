"""Signal 4, Critical CVE volume: CVEs published to NVD rated CRITICAL (CVSS v3.x or v4.0).

NVD's own analysts now score only a few percent of new CVEs, and the API's
cvssV3Severity / cvssV4Severity filters only match those NVD ("Primary")
scores. Filtering on them measures NVD's analyst throughput, not CVE volume.
So we fetch every CVE published in the range (2,000 per page, 120-day chunks,
the API's limit) and rate each one ourselves:

- nvd.severity_rule "primary_then_cna" (default): NVD's own score wins where it
  exists; otherwise the CNA's (vendor's) score is used. A CNA's over-rating
  doesn't count when NVD disagrees.
- "any": critical if any v3.x/v4.0 score says CRITICAL.

New CVEs take a few days to get any score, so every NVD window (current and
baseline) is shifted back by nvd.lag_days.
"""
import logging
import time
from datetime import timedelta

from .common import Item, SourceError, SourceResult, Window, count_in, http_get, parse_ts

log = logging.getLogger(__name__)
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_RANGE_DAYS = 120


METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")


def is_critical(cve, rule="primary_then_cna"):
    """Rate one CVE record from its v3.x/v4.0 metrics."""
    primary, secondary = [], []
    for key in METRIC_KEYS:
        for m in (cve.get("metrics") or {}).get(key, []) or []:
            sev = str((m.get("cvssData") or {}).get("baseSeverity", "")).upper()
            (primary if m.get("type") == "Primary" else secondary).append(sev)
    if rule == "any":
        return "CRITICAL" in primary + secondary
    scores = primary or secondary
    return "CRITICAL" in scores


def parse(pages, rule="primary_then_cna"):
    """pages: NVD JSON responses -> {cve_id: published UTC datetime} for critical CVEs."""
    out = {}
    for data in pages:
        try:
            vulns = data["vulnerabilities"]
        except (KeyError, TypeError) as e:
            raise SourceError("NVD: unexpected JSON shape") from e
        for v in vulns:
            cve = v.get("cve") or {}
            cid, ts = cve.get("id"), parse_ts(cve.get("published"))
            if cid and ts and cid not in out and is_critical(cve, rule):
                out[cid] = ts
    return out


def shift(window, lag_days):
    d = timedelta(days=lag_days)
    return Window(window.start - d, window.end - d)


def chunks(start, end, max_days=MAX_RANGE_DAYS):
    step = timedelta(days=max_days)
    while start < end:
        yield start, min(start + step, end)
        start += step


def compute(cves, current, baseline, lag_days=0):
    current = shift(current, lag_days)
    baseline = [shift(w, lag_days) for w in baseline]
    ts = list(cves.values())
    now = sorted((c for c, t in cves.items() if current.contains(t)), key=lambda c: cves[c], reverse=True)
    return SourceResult(
        raw=count_in(ts, current),
        baseline=[count_in(ts, w) for w in baseline],
        items=[Item(c) for c in now],
        extra={"lag_days": lag_days, "window_end": current.end.date().isoformat()},
    )


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def fetch(current, baseline, cfg, env):
    lag = int(cfg.get("nvd", {}).get("lag_days", 0))
    start = min(w.start for w in baseline + [current]) - timedelta(days=lag)
    end = current.end - timedelta(days=lag)
    key = env.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    pause = 0.8 if key else 6.5  # 50 or 5 requests per rolling 30 seconds

    rule = cfg.get("nvd", {}).get("severity_rule", "primary_then_cna")
    cves, seen = {}, 0
    for c_start, c_end in chunks(start, end):
        index = 0
        while True:
            params = {
                "pubStartDate": _fmt(c_start), "pubEndDate": _fmt(c_end),
                "resultsPerPage": PAGE, "startIndex": index,
            }
            http_cfg = {**cfg["http"], **cfg.get("nvd", {}).get("http", {})}
            resp = http_get(URL, params=params, headers=headers, http_cfg=http_cfg, name="NVD")
            try:
                data = resp.json()
            except ValueError as e:
                raise SourceError("NVD: response wasn't JSON") from e
            # Rate each page as it arrives; full records are large, so don't keep them
            for cid, ts in parse([data], rule).items():
                cves.setdefault(cid, ts)
            got = len(data.get("vulnerabilities", []))
            seen += got
            total = int(data.get("totalResults", 0))
            index += got
            time.sleep(pause)
            if got == 0 or index >= total:
                break
    log.info("NVD: %d CVEs in range, %d rated critical (%s)", seen, len(cves), rule)
    return compute(cves, current, baseline, lag)
