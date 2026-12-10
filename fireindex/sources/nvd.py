"""Signal 4, Critical CVE volume: CVEs published to NVD with CRITICAL severity.

Two queries over the full baseline range (cvssV3Severity=CRITICAL and
cvssV4Severity=CRITICAL), paged at 2,000 results, merged by CVE ID and bucketed
by `published`. No per-day calls.
"""
import logging
import time

from .common import Item, SourceError, SourceResult, count_in, http_get, parse_ts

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


def compute(cves, current, baseline):
    ts = list(cves.values())
    now = sorted((c for c, t in cves.items() if current.contains(t)), key=lambda c: cves[c], reverse=True)
    return SourceResult(
        raw=count_in(ts, current),
        baseline=[count_in(ts, w) for w in baseline],
        items=[Item(c) for c in now],
    )


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def fetch(current, baseline, cfg, env):
    start = min(w.start for w in baseline + [current])
    end = current.end
    if (end - start).days > MAX_RANGE_DAYS:
        raise SourceError("NVD: date range is over 120 days; lower normalise.baseline_days")
    key = env.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    pause = 0.8 if key else 6.5  # 50 or 5 requests per rolling 30 seconds

    pages = []
    for sev_param in ("cvssV3Severity", "cvssV4Severity"):
        index = 0
        while True:
            params = {
                "pubStartDate": _fmt(start), "pubEndDate": _fmt(end),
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
    return compute(cves, current, baseline)
