"""/ioc <indicator>: check an IP, domain, URL or file hash against open sources.

| Indicator     | AbuseIPDB | VirusTotal | URLhaus                    |
|---------------|-----------|------------|----------------------------|
| IPv4 / IPv6   | yes       | yes        | yes (host)                 |
| domain        |           | yes        | yes (host)                 |
| URL           |           | yes        | yes                        |
| MD5/SHA1/SHA256 |         | yes        | yes (MD5 and SHA-256 only) |

Each source needs its own free key (ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY,
ABUSECH_AUTH_KEY). A source without a key is left out of the reply. Defanged
input (1.2.3[.]4, hxxps://) is accepted, and replies always show the indicator
defanged so nobody clicks it.

VirusTotal's free API allows 4 lookups a minute and 500 a day, so results are
cached and a local limiter says "try again shortly" rather than hitting the wall.
"""
import base64
import ipaddress
import logging
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from .http import LookupFailed, get_json

log = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_API = "https://www.virustotal.com/api/v3/{}/{}"
VT_GUI = "https://www.virustotal.com/gui/{}/{}"
URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/{}/"

HASH_KINDS = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
# Hashes of an empty (zero-byte) file: every source has seen these, so a lookup says nothing.
EMPTY_FILE_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$", re.I)


class NotAnIndicator(ValueError):
    pass


@dataclass
class Indicator:
    kind: str       # ip, domain, url, hash
    value: str      # refanged, normalised
    label: str      # "IPv4", "domain", "URL", "SHA-256"...

    @property
    def defanged(self):
        return defang(self.value) if self.kind != "hash" else self.value


def refang(text):
    t = (text or "").strip().strip("<>`'\"")
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", ".", t, flags=re.I)
    t = re.sub(r"\[\s*:\s*\]", ":", t)
    t = re.sub(r"^hxxp", "http", t, flags=re.I)
    t = re.sub(r"^(https?)\[?:\]?//", r"\1://", t, flags=re.I)
    return t


def defang(value):
    v = re.sub(r"^http", "hxxp", value, flags=re.I)
    if ":" in v and "." not in v and "://" not in v:  # IPv6
        return v.replace(":", "[:]")
    return v.replace(".", "[.]")


def classify(text):
    """-> Indicator, or raise NotAnIndicator with a message for the person."""
    t = refang(text)
    if not t or " " in t:
        raise NotAnIndicator("Give one IP, domain, URL or file hash.")
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise NotAnIndicator(f"`{t}` is a private or reserved address, so open sources won't know it.")
        return Indicator("ip", str(ip), f"IPv{ip.version}")
    if re.fullmatch(r"[0-9a-fA-F]+", t) and len(t) in HASH_KINDS:
        if t.lower() in EMPTY_FILE_HASHES:
            raise NotAnIndicator(f"`{t.lower()}` is the {HASH_KINDS[len(t)]} of an empty (zero-byte) file. "
                                 "Malware sites serve empty files too, so sources list it, but it tells you nothing. "
                                 "The download was probably blocked or failed.")
        return Indicator("hash", t.lower(), HASH_KINDS[len(t)])
    if re.match(r"^https?://", t, re.I):
        return Indicator("url", t, "URL")
    if DOMAIN_RE.match(t.rstrip(".")):
        return Indicator("domain", t.rstrip(".").lower(), "domain")
    raise NotAnIndicator("That doesn't look like an IP, domain, URL (with http/https) or MD5/SHA-1/SHA-256 hash.")


# --- rate limiting and caching -------------------------------------------------

class RateLimited(RuntimeError):
    pass


class Limiter:
    """At most `per_minute` calls in any 60 seconds and `per_day` in any 24 hours."""

    def __init__(self, per_minute, per_day, clock=time.monotonic):
        self.per_minute, self.per_day, self.clock = per_minute, per_day, clock
        self.calls = deque()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = self.clock()
            while self.calls and now - self.calls[0] > 86400:
                self.calls.popleft()
            if len(self.calls) >= self.per_day:
                raise RateLimited("daily limit reached")
            recent = sum(1 for t in self.calls if now - t < 60)
            if recent >= self.per_minute:
                raise RateLimited("per-minute limit reached")
            self.calls.append(now)


class Cache:
    def __init__(self, ttl_seconds, clock=time.monotonic):
        self.ttl, self.clock, self.data = ttl_seconds, clock, {}
        self.lock = threading.Lock()

    def get(self, key):
        with self.lock:
            hit = self.data.get(key)
            if hit and self.clock() - hit[0] < self.ttl:
                return hit[1]
            self.data.pop(key, None)
            return None

    def put(self, key, value):
        with self.lock:
            if len(self.data) > 1000:
                self.data.clear()
            self.data[key] = (self.clock(), value)


# --- sources -------------------------------------------------------------------

@dataclass
class Finding:
    source: str
    level: int            # 0 = clean/not found, 1 = suspicious, 2 = malicious, -1 = unavailable
    summary: str          # one line, Slack mrkdwn
    link: str = ""


@dataclass
class Report:
    indicator: Indicator
    findings: list = field(default_factory=list)

    @property
    def verdict(self):
        levels = [f.level for f in self.findings if f.level >= 0]
        if not levels:
            return -1
        return max(levels)


def abuseipdb(ind, key, timeout, thresholds):
    data = get_json(ABUSEIPDB_URL, params={"ipAddress": ind.value, "maxAgeInDays": 90},
                    headers={"Key": key}, timeout=timeout, name="AbuseIPDB")
    d = (data or {}).get("data") or {}
    score = int(d.get("abuseConfidenceScore") or 0)
    reports, users = int(d.get("totalReports") or 0), int(d.get("numDistinctUsers") or 0)
    level = 2 if score >= thresholds["abuseipdb_malicious"] else 1 if score >= thresholds["abuseipdb_suspicious"] else 0
    bits = [f"confidence of abuse {score}%", f"{reports} report{'s' if reports != 1 else ''} from {users} "
            f"user{'s' if users != 1 else ''} in 90 days"]
    extra = [x for x in (d.get("isp"), d.get("usageType"), d.get("countryCode")) if x]
    if d.get("isTor"):
        extra.append("Tor exit node")
    if extra:
        bits.append(" · ".join(extra))
    link = f"https://www.abuseipdb.com/check/{ind.value}"
    return Finding("AbuseIPDB", level, ", ".join(bits), link)


def _vt_path(ind):
    if ind.kind == "ip":
        return "ip_addresses", ind.value, "ip-address"
    if ind.kind == "domain":
        return "domains", ind.value, "domain"
    if ind.kind == "url":
        uid = base64.urlsafe_b64encode(ind.value.encode()).decode().rstrip("=")
        return "urls", uid, "url"
    return "files", ind.value, "file"


def virustotal(ind, key, timeout, thresholds, limiter=None):
    if limiter:
        limiter.take()
    api, ident, gui = _vt_path(ind)
    data = get_json(VT_API.format(api, ident), headers={"x-apikey": key}, timeout=timeout, name="VirusTotal")
    link = VT_GUI.format(gui, ident)
    if data is None:
        return Finding("VirusTotal", 0, "not seen before", "")
    a = (data.get("data") or {}).get("attributes") or {}
    stats = a.get("last_analysis_stats") or {}
    mal, sus = int(stats.get("malicious") or 0), int(stats.get("suspicious") or 0)
    total = sum(int(v or 0) for v in stats.values())
    level = 2 if mal >= thresholds["vt_malicious"] else 1 if (mal + sus) > 0 else 0
    bits = [f"{mal}/{total} engines flag it as malicious" + (f", {sus} suspicious" if sus else "")]
    label = ((a.get("popular_threat_classification") or {}).get("suggested_threat_label")
             or a.get("meaningful_name") or "")
    if label:
        bits.append(f"label {label}")
    if a.get("as_owner"):
        bits.append(str(a["as_owner"]))
    return Finding("VirusTotal", level, ", ".join(bits), link)


def urlhaus(ind, key, timeout):
    if ind.kind in ("ip", "domain"):
        endpoint, form = "host", {"host": ind.value}
    elif ind.kind == "url":
        endpoint, form = "url", {"url": ind.value}
    elif ind.label in ("MD5", "SHA-256"):
        endpoint = "payload"
        form = {"md5_hash" if ind.label == "MD5" else "sha256_hash": ind.value}
    else:
        return None  # URLhaus doesn't index SHA-1
    data = get_json(URLHAUS_API.format(endpoint), method="POST", data=form, headers={"Auth-Key": key},
                    timeout=timeout, name="URLhaus") or {}
    status = data.get("query_status")
    if status in ("no_results", "not_found", "invalid_host", "invalid_url"):
        return Finding("URLhaus", 0, "not listed")
    if status != "ok":
        raise LookupFailed(f"URLhaus: {status or 'unexpected response'}")
    link = data.get("urlhaus_reference") or ""
    if endpoint == "host":
        n = int(data.get("url_count") or 0)
        online = sum(1 for u in data.get("urls") or [] if u.get("url_status") == "online")
        summary = f"listed: {n} malware URL{'s' if n != 1 else ''} on this host" + (f", {online} still online" if online else "")
    elif endpoint == "url":
        tags = ", ".join(data.get("tags") or [])
        summary = f"listed as {data.get('threat') or 'malware'} ({data.get('url_status', 'unknown')})" + (f", tags {tags}" if tags else "")
    else:
        sig = data.get("signature") or data.get("file_type") or "malware"
        n = int(data.get("url_count") or 0)
        summary = f"listed: {sig}, seen at {n} URL{'s' if n != 1 else ''}"
    return Finding("URLhaus", 2, summary, link)


# --- lookup and reply ----------------------------------------------------------

def lookup(ind, env, bcfg, vt_limiter=None):
    timeout = bcfg.get("timeout_seconds", 10)
    th = {"abuseipdb_malicious": 75, "abuseipdb_suspicious": 25, "vt_malicious": 3, **bcfg.get("ioc_thresholds", {})}
    report = Report(ind)
    plan = []
    if ind.kind == "ip" and env.get("ABUSEIPDB_API_KEY"):
        plan.append(("AbuseIPDB", lambda: abuseipdb(ind, env["ABUSEIPDB_API_KEY"], timeout, th)))
    if env.get("VIRUSTOTAL_API_KEY"):
        plan.append(("VirusTotal", lambda: virustotal(ind, env["VIRUSTOTAL_API_KEY"], timeout, th, vt_limiter)))
    if env.get("ABUSECH_AUTH_KEY"):
        plan.append(("URLhaus", lambda: urlhaus(ind, env["ABUSECH_AUTH_KEY"], timeout)))
    for name, fn in plan:
        try:
            f = fn()
        except RateLimited as e:
            f = Finding(name, -1, f"skipped: free API {e}, try again shortly")
        except LookupFailed as e:
            log.warning("%s", e)
            f = Finding(name, -1, "unavailable right now")
        if f is not None:
            report.findings.append(f)
    return report


VERDICT = {2: ":red_circle: *Malicious*", 1: ":large_orange_circle: *Suspicious*",
           0: ":large_green_circle: *No hits*", -1: ":white_circle: *No answer*"}


def format_reply(report):
    ind = report.indicator
    lines = [f"*IOC lookup:* `{ind.defanged}` ({ind.label})"]
    if not report.findings:
        lines.append("No lookup sources are configured. Add ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY or ABUSECH_AUTH_KEY.")
        return "\n".join(lines)
    v = report.verdict
    detail = {2: "at least one source lists it as malicious", 1: "some sources flag it",
              0: "nothing in these sources (which isn't proof it's safe)", -1: "every source failed"}[v]
    lines.append(f"{VERDICT[v]}: {detail}")
    for f in report.findings:
        name = f"<{f.link}|{f.source}>" if f.link else f.source
        lines.append(f"• {name}: {f.summary}")
    return "\n".join(lines)
