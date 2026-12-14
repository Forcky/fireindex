"""/cve CVE-2026-1234: score, exploit status and a plain-English summary.

Sources (all free):
- NVD CVE API 2.0 (score, description, weakness, affected products, exploit references)
- CISA KEV catalogue (exploited in the wild, ransomware use), cached for a few hours
- FIRST EPSS (chance of exploitation in the next 30 days)

The plain-English line is built from the CVSS vector and the CWE, so no AI
service or extra key is needed.
"""
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import date

from ..sources import kev as kev_source
from .http import LookupFailed, get_json

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_PAGE = "https://nvd.nist.gov/vuln/detail/{}"
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={}"
CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,})\b", re.I)

# Most common weakness types, in plain words. Anything else falls back to NVD's text.
CWE_NAMES = {
    "CWE-20": "input validation", "CWE-22": "path traversal", "CWE-77": "command injection",
    "CWE-78": "OS command injection", "CWE-79": "cross-site scripting (XSS)", "CWE-89": "SQL injection",
    "CWE-94": "code injection", "CWE-119": "memory corruption", "CWE-120": "buffer overflow",
    "CWE-121": "stack-based buffer overflow", "CWE-122": "heap-based buffer overflow",
    "CWE-125": "out-of-bounds read", "CWE-190": "integer overflow", "CWE-200": "information disclosure",
    "CWE-269": "privilege management", "CWE-276": "insecure default permissions",
    "CWE-284": "access control", "CWE-285": "authorisation", "CWE-287": "authentication bypass",
    "CWE-288": "authentication bypass", "CWE-306": "missing authentication",
    "CWE-307": "brute-force protection", "CWE-352": "cross-site request forgery (CSRF)",
    "CWE-400": "resource exhaustion", "CWE-415": "double free", "CWE-416": "use-after-free",
    "CWE-434": "unrestricted file upload", "CWE-476": "null pointer dereference",
    "CWE-502": "insecure deserialisation", "CWE-601": "open redirect", "CWE-611": "XML external entity (XXE)",
    "CWE-639": "insecure direct object reference", "CWE-787": "out-of-bounds write",
    "CWE-798": "hard-coded credentials", "CWE-822": "untrusted pointer dereference",
    "CWE-843": "type confusion", "CWE-862": "missing authorisation", "CWE-863": "incorrect authorisation",
    "CWE-918": "server-side request forgery (SSRF)", "CWE-1321": "prototype pollution",
}

GENERIC_CWES = {"CWE-20", "CWE-119", "CWE-200", "CWE-269", "CWE-284", "CWE-285"}

ATTACK_VECTOR = {"N": "over the network", "A": "from the same local network",
                 "L": "with local access to the machine", "P": "with physical access to the device"}
PRIVILEGES = {"N": "without logging in", "L": "with an ordinary user account", "H": "with an admin account"}
USER_ACTION = {"N": "without anyone clicking anything", "R": "if someone is tricked into opening a link or file",
               "P": "if someone is tricked into opening a link or file",
               "A": "if someone is tricked into opening a link or file"}


@dataclass
class Score:
    base: float
    severity: str
    version: str
    vector: str
    by_nvd: bool


@dataclass
class CveInfo:
    id: str
    found: bool = False
    description: str = ""
    published: str = ""
    status: str = ""
    score: Score = None
    cwes: list = field(default_factory=list)
    product: str = ""
    exploit_refs: int = 0
    kev: dict = None
    epss: float = None
    percentile: float = None
    errors: list = field(default_factory=list)


def normalise_id(text):
    m = CVE_RE.search(text or "")
    return f"CVE-{m.group(1)}-{m.group(2)}" if m else None


# --- KEV cache --------------------------------------------------------------

class KevCache:
    def __init__(self, ttl_seconds=6 * 3600, fetch=None):
        self.ttl = ttl_seconds
        self._fetch = fetch or self._download
        self._by_cve, self._at = None, 0.0
        self._lock = threading.Lock()

    @staticmethod
    def _download():
        data = get_json(kev_source.URL, timeout=20, name="KEV")
        return {v.get("cveID"): v for v in (data or {}).get("vulnerabilities", [])}

    def get(self, cve_id):
        with self._lock:
            if self._by_cve is None or time.monotonic() - self._at > self.ttl:
                try:
                    self._by_cve, self._at = self._fetch(), time.monotonic()
                except LookupFailed:
                    if self._by_cve is None:
                        raise
                    log.warning("KEV refresh failed; using the cached copy")
            return self._by_cve.get(cve_id)


# --- NVD parsing --------------------------------------------------------------

METRICS = (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))


def pick_score(metrics):
    """NVD's own (Primary) score first, else the vendor's (CNA). Within each, v3.1, then 4.0, 3.0, 2.0."""
    for want_primary in (True, False):
        for key, version in METRICS:
            for m in (metrics or {}).get(key, []) or []:
                if (m.get("type") == "Primary") != want_primary:
                    continue
                d = m.get("cvssData") or {}
                if d.get("baseScore") is None:
                    continue
                sev = d.get("baseSeverity") or m.get("baseSeverity") or ""
                return Score(float(d["baseScore"]), str(sev).capitalize(), version,
                             d.get("vectorString", ""), want_primary)
    return None


def cpe_product(cve):
    """'Fortinet FortiOS' from the first vulnerable CPE, if any."""
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable"):
                    parts = (match.get("criteria") or "").split(":")
                    if len(parts) > 4:
                        def nice(s):
                            return s.replace("_", " ").replace("\\", "")
                        vendor, product = nice(parts[3]), nice(parts[4])
                        if product.lower().startswith(vendor.lower()):
                            return product.title() if product.islower() else product
                        return " ".join(w if not w.islower() else w.title() for w in (vendor, product))
    return ""


def parse_nvd(data, info):
    vulns = (data or {}).get("vulnerabilities") or []
    if not vulns:
        return info
    cve = vulns[0].get("cve") or {}
    info.found = True
    info.description = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    info.published = (cve.get("published") or "")[:10]
    info.status = cve.get("vulnStatus", "")
    info.score = pick_score(cve.get("metrics"))
    cwes = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    info.cwes = cwes
    info.product = cpe_product(cve)
    info.exploit_refs = sum(1 for r in cve.get("references") or [] if "Exploit" in (r.get("tags") or []))
    return info


def vector_parts(vector):
    return dict(p.split(":", 1) for p in (vector or "").split("/")[1:] if ":" in p)


def plain_english(info):
    """One or two sentences a non-specialist can follow."""
    # Prefer a specific weakness ("command injection") over a broad one ("input validation")
    known = [c for c in info.cwes if c in CWE_NAMES]
    specific = [c for c in known if c not in GENERIC_CWES]
    weakness = CWE_NAMES[(specific or known)[0]] if known else ""
    # KEV has the vendor's own capitalisation ("FortiOS"); CPE names are lower case
    kev_product = (f"{info.kev.get('vendorProject', '')} {info.kev.get('product', '')}".strip()
                   if info.kev else "")
    product = kev_product or info.product
    what = f"{article(weakness)} {weakness} flaw" if weakness else "A flaw"
    first = f"{what} in {product}." if product else f"{what}."
    if not info.score or not info.score.vector:
        return first
    v = vector_parts(info.score.vector)
    how = [ATTACK_VECTOR.get(v.get("AV"), ""), PRIVILEGES.get(v.get("PR"), ""), USER_ACTION.get(v.get("UI"), "")]
    how = [h for h in how if h]
    impact_keys = ("VC", "VI", "VA") if info.score.version == "4.0" else ("C", "I", "A")
    high = [k for k in impact_keys if v.get(k) == "H"]
    if len(high) == 3:
        impact = "could take full control of the affected system"
    elif high:
        words = {"C": "read data it shouldn't", "VC": "read data it shouldn't", "I": "change data or settings",
                 "VI": "change data or settings", "A": "crash or disrupt it", "VA": "crash or disrupt it"}
        impact = "could " + " and ".join(words[k] for k in high)
    elif any(v.get(k) == "L" for k in impact_keys):
        impact = "would have limited impact"
    else:
        impact = ""
    if not how:
        return first
    sentence = "An attacker can exploit it " + _join(how)
    if impact:
        sentence += f", and {impact}"
    return f"{first} {sentence}."


def article(phrase):
    p = phrase.lower()
    if p.startswith(("use", "uni", "user")):
        return "A"
    return "An" if p[:1] in "aeiou" or p.startswith(("xml", "xss")) else "A"


def _join(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


# --- lookup -------------------------------------------------------------------

def lookup(cve_id, env, kev_cache, timeout=10):
    info = CveInfo(cve_id)
    headers = {"apiKey": env["NVD_API_KEY"]} if env.get("NVD_API_KEY") else {}
    try:
        parse_nvd(get_json(NVD_URL, params={"cveId": cve_id}, headers=headers, timeout=timeout, name="NVD"), info)
    except LookupFailed as e:
        info.errors.append("NVD")
        log.warning("%s", e)
    try:
        info.kev = kev_cache.get(cve_id)
    except LookupFailed as e:
        info.errors.append("CISA KEV")
        log.warning("%s", e)
    try:
        data = get_json(EPSS_URL, params={"cve": cve_id}, timeout=timeout, name="EPSS")
        rows = (data or {}).get("data") or []
        if rows:
            info.epss, info.percentile = float(rows[0]["epss"]), float(rows[0]["percentile"])
    except (LookupFailed, KeyError, ValueError, TypeError) as e:
        info.errors.append("EPSS")
        log.warning("EPSS: %s", e)
    return info


# --- formatting ---------------------------------------------------------------

SEV_EMOJI = {"Critical": ":red_circle:", "High": ":large_orange_circle:", "Medium": ":large_yellow_circle:",
             "Low": ":large_green_circle:"}


def esc(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def shorten(text, limit):
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "…"


def _date(iso):
    try:
        d = date.fromisoformat(iso[:10])
    except (TypeError, ValueError):
        return iso or ""
    return f"{d.day} {d:%b %Y}"


def format_reply(info, max_description=400):
    link = NVD_PAGE.format(info.id)
    if not info.found and not info.kev:
        if "NVD" in info.errors:
            return f"Couldn't reach NVD to look up *{info.id}*. Try again in a minute."
        return (f"NVD has no record of *{info.id}*. It may be reserved but not yet published, "
                "or the ID may be mistyped.")
    title = info.kev.get("vulnerabilityName") if info.kev else (info.product or "")
    lines = [f"*<{link}|{info.id}>*" + (f": {esc(title)}" if title else "")]

    s = info.score
    if s:
        who = "NVD" if s.by_nvd else "vendor"
        lines.append(f"{SEV_EMOJI.get(s.severity, ':white_circle:')} *Score:* {s.base:.1f} {s.severity} "
                     f"(CVSS {s.version}, {who})")
    elif info.found:
        lines.append(":white_circle: *Score:* not scored yet")

    if info.kev:
        bits = [f"Yes. In <{KEV_PAGE.format(info.id)}|CISA KEV> since {_date(info.kev.get('dateAdded', ''))}"]
        if str(info.kev.get("knownRansomwareCampaignUse", "")).lower() == "known":
            bits.append("used in ransomware campaigns")
        lines.append(":fire: *Exploited in the wild:* " + ", ".join(bits) + ".")
    elif "CISA KEV" not in info.errors:
        lines.append(":large_green_circle: *Exploited in the wild:* not in CISA KEV.")
    if info.epss is not None:
        rank = ("in the top 1% of CVEs" if info.percentile >= 0.99
                else f"higher than {int(info.percentile * 100)}% of CVEs")
        lines.append(f":crystal_ball: *Exploit odds:* {info.epss:.1%} chance of exploitation in the next 30 days "
                     f"(EPSS; {rank}).")
    if info.exploit_refs:
        n = info.exploit_refs
        lines.append(f":hammer: *Public exploit:* NVD links {n} exploit reference{'s' if n != 1 else ''}.")

    lines.append(f"*In plain English:* {esc(plain_english(info))}")
    if info.description:
        lines.append("> " + esc(shorten(info.description, max_description)))
    foot = []
    if info.published:
        foot.append(f"Published {_date(info.published)}")
    if info.status:
        foot.append(f"NVD status: {info.status}")
    if info.errors:
        foot.append(f"{' and '.join(info.errors)} unavailable")
    if foot:
        lines.append("_" + " · ".join(foot) + "_")
    return "\n".join(lines)
