"""Shared bits for the source modules: result types, windows, HTTP with retry."""
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import requests
from dateutil import parser as dtparser

log = logging.getLogger(__name__)
# Keep this plain: cyber.gov.au stalls requests whose User-Agent contains a URL.
USER_AGENT = "fireindex/1.0"


class SourceError(RuntimeError):
    """A source couldn't be fetched or parsed."""


@dataclass
class Item:
    """Something worth naming in the caption."""
    title: str
    link: str = ""
    kind: str = ""  # e.g. "alert" / "advisory" for ACSC


@dataclass
class SourceResult:
    raw: float                       # value for the current window
    baseline: list = None            # values for the previous rolling windows (None for ACSC)
    items: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Window:
    start: datetime  # inclusive, UTC
    end: datetime    # exclusive, UTC

    def contains(self, ts):
        return self.start <= ts < self.end


def make_windows(run_utc, hours, days):
    """Current window plus one window of the same length ending at the same
    time of day on each of the previous `days` days."""
    length = timedelta(hours=hours)
    current = Window(run_utc - length, run_utc)
    baseline = []
    for d in range(1, days + 1):
        end = run_utc - timedelta(days=d)
        baseline.append(Window(end - length, end))
    return current, baseline


def parse_ts(value):
    """Parse a timestamp string to aware UTC. Naive values are taken as UTC."""
    if not value:
        return None
    try:
        ts = dtparser.parse(str(value))
    except (ValueError, OverflowError):
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def count_in(timestamps, window, weights=None):
    """Sum of weights (default 1 each) for timestamps inside the window."""
    if weights is None:
        return sum(1 for t in timestamps if window.contains(t))
    return sum(w for t, w in zip(timestamps, weights) if window.contains(t))


def http_get(url, *, params=None, headers=None, http_cfg=None, name="source"):
    """GET with a timeout and one retry with backoff. Handles HTTP 429.

    Headers may carry API keys, so they are never logged.
    """
    http_cfg = http_cfg or {}
    timeout = http_cfg.get("timeout_seconds", 30)
    retries = http_cfg.get("retries", 1)
    backoff = http_cfg.get("backoff_seconds", 10)
    hdrs = {"User-Agent": USER_AGENT}
    hdrs.update(headers or {})

    last_err = None
    for attempt in range(retries + 1):
        try:
            resp = requests.get(url, params=params, headers=hdrs, timeout=timeout)
            if resp.status_code == 429 or resp.status_code >= 500:
                wait = backoff * (attempt + 1)
                retry_after = resp.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    wait = min(int(retry_after), 120)
                last_err = SourceError(f"{name}: HTTP {resp.status_code}")
                if attempt < retries:
                    log.warning("%s: HTTP %s, retrying in %ss", name, resp.status_code, wait)
                    time.sleep(wait)
                continue
            if resp.status_code != 200:
                raise SourceError(f"{name}: HTTP {resp.status_code}")
            return resp
        except requests.RequestException as e:
            # Don't include the exception's request details; just its type.
            last_err = SourceError(f"{name}: {type(e).__name__}")
            if attempt < retries:
                log.warning("%s: %s, retrying in %ss", name, type(e).__name__, backoff)
                time.sleep(backoff)
    raise last_err
