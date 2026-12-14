"""Small HTTP helper for interactive lookups: short timeouts, no retries (a
person is waiting), 404 means "not found" rather than an error, and API keys
in headers are never logged."""
import logging

import requests

from ..sources.common import USER_AGENT

log = logging.getLogger(__name__)


class LookupFailed(RuntimeError):
    """A lookup service failed (not "not found")."""


def get_json(url, *, params=None, headers=None, timeout=10, name="lookup", method="GET", data=None):
    """-> parsed JSON, or None for HTTP 404. Raises LookupFailed on anything else."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    try:
        resp = requests.request(method, url, params=params, headers=hdrs, data=data, timeout=timeout)
    except requests.RequestException as e:
        raise LookupFailed(f"{name}: {type(e).__name__}") from None
    if resp.status_code == 404:
        return None
    if resp.status_code == 429:
        raise LookupFailed(f"{name}: rate limited")
    if resp.status_code != 200:
        raise LookupFailed(f"{name}: HTTP {resp.status_code}")
    try:
        return resp.json()
    except ValueError:
        raise LookupFailed(f"{name}: response wasn't JSON") from None
