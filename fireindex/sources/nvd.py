"""Signal 4, Critical CVE volume: CVEs published to NVD with CRITICAL severity.

Two queries over the full baseline range (cvssV3Severity=CRITICAL and
cvssV4Severity=CRITICAL), paged at 2,000 results, merged by CVE ID and bucketed
by `published`. No per-day calls (the range is split into 120-day chunks, the
API's limit, only when it's longer than that).

NVD takes weeks to rate new CVEs, so the newest ones aren't CRITICAL yet and a
recent window always looks quiet next to a fully rated baseline. To avoid that,
every NVD window (current and baseline) is shifted back by `nvd.lag_days`.
"""
import logging
import time
from datetime import timedelta

from .common import Item, SourceError, SourceResult, Window, count_in, http_get, parse_ts

log = logging.getLogger(__name__)
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_RANGE_DAYS = 120


def parse(pages):
    """pages: list of NVD JSON responses -> {cve_id: published UTC datetime}."""
    out = {}
    for data in pages:
        try:
            vulns = data["vulnerabilities"]
        except (KeyError, TypeError) as e:
            raise SourceError("NVD: unexpected JSON shape") from e
        for v in vulns:
            cve = v.get("cve") or {}
            cid, ts = cve.get("id"), parse_ts(cve.get("published"))
            if cid and ts:
                out.setdefault(cid, ts)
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

    pages = []
    for (c_start, c_end), sev_param in ((c, s) for c in chunks(start, end)
                                        for s in ("cvssV3Severity", "cvssV4Severity")):
        index = 0
        while True:
            params = {
                "pubStartDate": _fmt(c_start), "pubEndDate": _fmt(c_end),
                sev_param: "CRITICAL", "resultsPerPage": PAGE, "startIndex": index,
            }
            resp = http_get(URL, params=params, headers=headers, http_cfg=cfg["http"], name="NVD")
            try:
                data = resp.json()
            except ValueError as e:
                raise SourceError("NVD: response wasn't JSON") from e
            pages.append(data)
            got = len(data.get("vulnerabilities", []))
            total = int(data.get("totalResults", 0))
            index += got
            time.sleep(pause)
            if got == 0 or index >= total:
                break
    cves = parse(pages)
    log.info("NVD: %d critical CVEs in range", len(cves))
    return compute(cves, current, baseline, lag)
