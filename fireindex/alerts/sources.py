"""Alert sources. Each one turns a feed into a list of Alert objects.

To add a source: subclass Source (or RssSource and override `build`), give it
`fetch() -> list[Alert]`, register it in KINDS, and list it under alerts.sources
in config.yaml. Each alert needs an id that is stable across runs; that's what
stops it being posted twice.

Options every source takes in config.yaml:
- channel_env: name of the env var/secret holding this source's Slack channel, or a
  list of names (the first one that's set wins). If none is set, the source is
  skipped (an opt-in channel that doesn't exist yet).
- include / exclude: regex matched against each item's title (case-insensitive);
  keep only matches / drop matches.
- min_severity: drop items rated below this (low, medium, high, critical). Items
  with no rating are kept.
- digest_over: if more than this many new items would post in one run (a vendor's
  monthly patch day), post one summary message listing them instead.
- optional: true = a failure never fails the job (e.g. ACSC, which blocks GitHub's runners).
- enabled: false = ignore the source.
"""
import html
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

import feedparser

from ..sources import acsc as acsc_source
from ..sources import kev as kev_source
from ..sources import ransomware as rl_source
from ..sources.common import SourceError, http_get, parse_ts
from ..sources.breaches import STATUS_SUFFIX, _field
from .suppliers import supplier_of

EASTERN = ZoneInfo("America/New_York")
# Used by min_severity and to order digests; vendors use different words for the same level.
SEVERITY_RANK = {"none": 0, "informational": 0, "low": 1, "moderate": 2, "medium": 2,
                 "important": 3, "high": 3, "critical": 4}
NVD_CVE = "https://nvd.nist.gov/vuln/detail/{}"
KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


@dataclass
class Alert:
    source: str           # config name of the source, e.g. "au_breaches"
    id: str               # stable per source (RSS guid)
    kind: str             # item type, e.g. "Australian data breach"
    title: str
    published: datetime   # aware UTC
    text: str             # Slack mrkdwn body
    link: str = ""
    meta: dict = field(default_factory=dict)

    @property
    def key(self):
        return f"{self.source}:{self.id}"


def clean(text):
    """HTML/CDATA description -> plain text with paragraph breaks kept."""
    text = re.sub(r"<br\s*/?>|</p>", "\n", text or "", flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def slack_escape(text):
    """Slack mrkdwn needs &, < and > escaped in plain text."""
    return (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def shorten(text, limit):
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip(",;:")
    return cut + "…"


class Source:
    """Base class: config plumbing shared by every source."""

    def __init__(self, name, scfg, http_cfg, env=None):
        self.name = name
        self.cfg = scfg
        self.http_cfg = http_cfg
        self.env = env or {}
        self.kind = scfg.get("kind", "New item")
        self.channel_env = scfg.get("channel_env")
        self.optional = bool(scfg.get("optional", False))
        self.digest_over = scfg.get("digest_over")
        self.home = scfg.get("home", "")
        self._include = re.compile(scfg["include"], re.I) if scfg.get("include") else None
        self._exclude = re.compile(scfg["exclude"], re.I) if scfg.get("exclude") else None
        self.min_rank = SEVERITY_RANK.get(str(scfg.get("min_severity", "")).lower(), -1)

    def fetch(self):
        raise NotImplementedError

    def select(self, alerts):
        """Apply the include/exclude/min_severity filters from config."""
        out = []
        for a in alerts:
            if self._include and not self._include.search(a.title):
                continue
            if self._exclude and self._exclude.search(a.title):
                continue
            r = a.meta.get("rank", -1) if isinstance(a.meta, dict) else -1
            if r >= 0 and r < self.min_rank:
                continue
            out.append(a)
        return out

    def digest(self, alerts):
        """One Slack message summarising many new items, most severe first."""
        limit = int(self.cfg.get("digest_max_lines", 20))
        ordered = sorted(alerts, key=lambda a: (-(a.meta or {}).get("rank", -1), a.title))
        emoji = self.cfg.get("emoji", ":shield:")
        lines = [f"{emoji} *{slack_escape(self.kind)}: {len(alerts)} new*"]
        for a in ordered[:limit]:
            item = f"<{a.link}|{slack_escape(a.title)}>" if a.link else slack_escape(a.title)
            sev = (a.meta or {}).get("severity") or ""
            lines.append(f"• {item}" + (f" ({slack_escape(sev.capitalize())})" if sev else ""))
        if len(alerts) > limit:
            more = f"…and {len(alerts) - limit} more"
            lines.append(f"• <{self.home}|{more}>" if self.home else f"• {more}")
        return "\n".join(lines)


class RssSource(Source):
    """Generic RSS/Atom source: one alert per entry, keyed by guid (or link)."""

    def __init__(self, name, scfg, http_cfg, env=None):
        super().__init__(name, scfg, http_cfg, env)
        self.url = scfg["url"]
        self.raw = None  # the last feed fetched

    def fetch(self):
        self.raw = http_get(self.url, http_cfg=self.http_cfg, name=self.name).content
        return self.parse(self.raw)

    def parse(self, raw):
        parsed = feedparser.parse(raw)
        if parsed.bozo and not parsed.entries:
            raise SourceError(f"{self.name}: couldn't parse feed")
        out, seen = [], set()
        for e in parsed.entries:
            uid = e.get("id") or e.get("link")
            if not uid or uid in seen:
                continue
            seen.add(uid)
            t = e.get("published_parsed") or e.get("updated_parsed")
            published = datetime(*t[:6], tzinfo=timezone.utc) if t else None
            if published is None:
                continue
            out.append(self.build(e, uid, published))
        return out

    def build(self, e, uid, published):
        title = (e.get("title") or "").strip()
        summary = clean(e.get("summary") or e.get("description") or "")
        link = e.get("link") or ""
        body = shorten(summary, self.cfg.get("max_summary_chars", 500))
        head = f"*{slack_escape(self.kind)}: {slack_escape(title)}*"
        if link:
            head = f"*{slack_escape(self.kind)}: <{link}|{slack_escape(title)}>*"
        return Alert(self.name, uid, self.kind, title, published, f"{head}\n{slack_escape(body)}", link)


class IronSightsBreaches(RssSource):
    """IronSights Australian Data Breach Tracker. Entries are human-reviewed,
    have stable UUID guids, and end their title with a status ("— Confirmed")."""

    STATUS_EMOJI = {"confirmed": ":rotating_light:", "investigating": ":mag:",
                    "claimed": ":skull:", "resolved": ":white_check_mark:"}

    def build(self, e, uid, published):
        title = (e.get("title") or "").strip()
        m = STATUS_SUFFIX.search(title)
        status = m.group(1).lower() if m else ""
        org = STATUS_SUFFIX.sub("", title)
        desc = clean(e.get("summary") or e.get("description") or "")
        # The last paragraph is the "Sector: … · Source: …" metadata line
        story, _, metaline = desc.rpartition("Sector:")
        story = story.strip() if metaline else desc
        sector = _field("Sector: " + metaline, "Sector") if metaline else ""
        affected = _field(metaline, "Affected") if metaline else ""
        reported_by = _field(metaline, "Source") if metaline else ""
        threat = _field(metaline, "Threat actor") if metaline else ""

        emoji = self.STATUS_EMOJI.get(status, ":rotating_light:")
        link = e.get("link") or self.cfg.get("home", "")
        lines = [f"{emoji} *{slack_escape(self.kind)}: {slack_escape(org)}*"
                 + (f" ({status.capitalize()})" if status else "")]
        lines.append(slack_escape(shorten(story, self.cfg.get("max_summary_chars", 500))))
        facts = []
        if sector:
            facts.append(f"Sector: {sector}")
        if affected:
            facts.append(f"Affected: {shorten(affected, 120)}")
        if threat and not threat.lower().startswith("unknown"):
            facts.append(f"Threat actor: {shorten(threat, 60)}")
        if reported_by:
            facts.append(f"Reported by: {shorten(reported_by, 100)}")
        if facts:
            lines.append("_" + slack_escape(" · ".join(facts)) + "_")
        if link:
            lines.append(f"<{link}|More on IronSights>")
        meta = {"status": status, "sector": sector}
        supplier, short_org = supplier_of(org)
        if supplier:  # grouped per supplier when the source has supplier_grouping
            meta.update(supplier=supplier, org=short_org, affected=affected)
        return Alert(self.name, uid, self.kind, org, published, "\n".join(lines), link, meta)


class KevSource(Source):
    """CISA Known Exploited Vulnerabilities: one alert per CVE added to the catalogue.

    Only entries added in the last `recent_days` days are returned, so the state
    file holds weeks of KEV adds rather than the whole catalogue. `dateAdded` has
    no time of day; it's taken as midnight US Eastern on that date.
    """

    def fetch(self):
        resp = http_get(kev_source.URL, http_cfg=self.http_cfg, name=self.name)
        try:
            data = resp.json()
        except ValueError as e:
            raise SourceError(f"{self.name}: response wasn't JSON") from e
        return self.parse(data)

    def parse(self, data, today=None):
        try:
            vulns = data["vulnerabilities"]
        except (KeyError, TypeError) as e:
            raise SourceError(f"{self.name}: unexpected JSON shape") from e
        today = today or datetime.now(timezone.utc).date()
        cutoff = today - timedelta(days=int(self.cfg.get("recent_days", 30)))
        out, seen = [], set()
        for v in vulns:
            cve = (v.get("cveID") or "").strip()
            try:
                added = date.fromisoformat((v.get("dateAdded") or "")[:10])
            except ValueError:
                continue
            if not cve or cve in seen or added < cutoff:
                continue
            seen.add(cve)
            published = datetime.combine(added, time(0, 0), tzinfo=EASTERN).astimezone(timezone.utc)
            out.append(self.build(v, cve, published))
        return out

    def build(self, v, cve, published):
        vendor, product = (v.get("vendorProject") or "").strip(), (v.get("product") or "").strip()
        name = (v.get("vulnerabilityName") or f"{vendor} {product}").strip()
        ransomware = str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
        link = NVD_CVE.format(cve)
        lines = [f":warning: *{slack_escape(self.kind)}: <{link}|{cve}>* {slack_escape(name)}"]
        desc = shorten(v.get("shortDescription") or "", self.cfg.get("max_summary_chars", 400))
        if desc:
            lines.append(slack_escape(desc))
        facts = []
        if vendor or product:
            facts.append(f"Product: {vendor} {product}".strip())
        if ransomware:
            facts.append("Known ransomware use")
        if v.get("dueDate"):
            facts.append(f"US federal fix-by: {v['dueDate']}")
        if facts:
            lines.append("_" + slack_escape(" · ".join(facts)) + "_")
        lines.append(f"<{KEV_CATALOG}|CISA KEV catalogue>")
        return Alert(self.name, cve, self.kind, f"{cve} {name}", published, "\n".join(lines), link,
                     {"ransomware": ransomware, "vendor": vendor, "product": product})


class AcscSource(Source):
    """ASD's ACSC alerts and advisories: both RSS feeds merged, de-duplicated by link
    (as the gauge does). Titles starting with the critical prefix get a siren."""

    def __init__(self, name, scfg, http_cfg, env=None):
        super().__init__(name, scfg, http_cfg, env)
        self.feeds = scfg.get("feeds") or acsc_source.FEEDS
        self.critical_prefix = scfg.get("critical_prefix", "CRITICAL ALERT")

    def fetch(self):
        raw = {kind: http_get(url, http_cfg=self.http_cfg, name=f"{self.name} {kind}").content
               for kind, url in self.feeds.items()}
        return self.parse(raw)

    def parse(self, raw):
        out, seen = [], set()
        for kind, body in raw.items():
            parsed = feedparser.parse(body)
            if parsed.bozo and not parsed.entries:
                raise SourceError(f"{self.name}: couldn't parse {kind} feed")
            for e in parsed.entries:
                link = (e.get("link") or "").strip()
                uid = link.rstrip("/").lower() or e.get("id") or (e.get("title") or "").strip()
                if not uid or uid in seen:
                    continue
                seen.add(uid)
                t = e.get("published_parsed") or e.get("updated_parsed")
                if not t:
                    continue
                published = datetime(*t[:6], tzinfo=timezone.utc)
                out.append(self.build(e, uid, published, kind, link))
        return out

    def build(self, e, uid, published, kind, link):
        title = (e.get("title") or "").strip()
        critical = title.upper().startswith(self.critical_prefix.upper())
        emoji = ":rotating_light:" if critical else ":australia:"
        label = f"ACSC {kind}"
        head = slack_escape(title)
        if link:
            head = f"<{link}|{head}>"
        lines = [f"{emoji} *{slack_escape(label)}: {head}*"]
        summary = shorten(clean(e.get("summary") or e.get("description") or ""),
                          self.cfg.get("max_summary_chars", 400))
        if summary:
            lines.append(slack_escape(summary))
        return Alert(self.name, uid, label, title, published, "\n".join(lines), link,
                     {"kind": kind, "critical": critical})


class RansomwareLiveClaims(Source):
    """Ransomware leak-site claims against organisations in one country, from the
    ransomware.live PRO API (the same /victims/ endpoint the gauge uses).

    Only victims discovered in the last `recent_days` days are returned. Their
    terms ask us to credit "Source: Ransomware.live", which every post does.
    """

    VICTIM_URL = "https://www.ransomware.live/id/{}"

    def __init__(self, name, scfg, http_cfg, env=None):
        super().__init__(name, scfg, http_cfg, env)
        self.country = scfg.get("country", "AU").upper()

    def fetch(self, now=None):
        key = self.env.get("RANSOMWARE_LIVE_API_KEY")
        if not key:
            raise SourceError(f"{self.name}: RANSOMWARE_LIVE_API_KEY not set")
        now = now or datetime.now(timezone.utc)
        since = now - timedelta(days=int(self.cfg.get("recent_days", 30)))
        headers = {"X-API-KEY": key, "Accept": "application/json"}
        records = []
        for year, month in rl_source.months_between(since, now):
            offset = 0
            for _ in range(rl_source.MAX_PAGES):
                params = {"year": year, "month": month, "limit": rl_source.PAGE_LIMIT}
                if offset:
                    params["offset"] = offset
                resp = http_get(f"{rl_source.BASE}/victims/", params=params, headers=headers,
                                http_cfg=self.http_cfg, name=self.name)
                try:
                    payload = resp.json()
                except ValueError as e:
                    raise SourceError(f"{self.name}: response wasn't JSON") from e
                page = rl_source._records(payload)
                records.extend(page)
                nxt = payload.get("next_offset") if isinstance(payload, dict) else None
                if not nxt or not page:
                    break
                offset = nxt
        return self.parse(records, now)

    def parse(self, records, now=None):
        now = now or datetime.now(timezone.utc)
        since = now - timedelta(days=int(self.cfg.get("recent_days", 30)))
        out, seen = [], set()
        for r in records:
            if not isinstance(r, dict):
                continue
            if str(r.get("country") or "").strip().upper() != self.country:
                continue
            ts = None
            for f in rl_source.DATE_FIELDS:
                ts = parse_ts(r.get(f))
                if ts:
                    break
            if ts is None or ts < since:
                continue
            name = (r.get("victim") or r.get("post_title") or "").strip()
            group = (r.get("group") or r.get("group_name") or "").strip()
            uid = str(r.get("id") or f"{group.lower()}:{name.lower()}")
            if not name or uid in seen:
                continue
            seen.add(uid)
            out.append(self.build(r, uid, ts, name, group))
        return out

    def build(self, r, uid, published, name, group):
        link = r.get("permalink") or r.get("url") or (self.VICTIM_URL.format(r["id"]) if r.get("id") else "")
        if not str(link).startswith("http"):
            link = ""
        lines = [f":skull: *{slack_escape(self.kind)}: {slack_escape(name)}*"
                 + (f" (claimed by {slack_escape(group)})" if group else "")]
        desc = shorten(clean(r.get("description") or ""), self.cfg.get("max_summary_chars", 400))
        if desc:
            lines.append(slack_escape(desc))
        facts = []
        sector = (r.get("activity") or r.get("sector") or "").strip()
        if sector and sector.lower() not in ("not found", "unknown"):
            facts.append(f"Sector: {sector}")
        site = (r.get("website") or r.get("domain") or "").strip()
        if looks_like_host(site):  # the field sometimes holds the company name instead
            facts.append(f"Website: {defang(site)}")
        facts.append(f"Listed: {published:%d %b %Y}")
        lines.append("_" + slack_escape(" · ".join(facts)) + "_")
        tail = "Leak-site claims are unverified. Source: Ransomware.live"
        if link:
            tail = f"<{link}|View on Ransomware.live> · " + tail
        lines.append(tail)
        return Alert(self.name, uid, self.kind, name, published, "\n".join(lines), link,
                     {"group": group, "sector": sector})


HOST_RE = re.compile(r"^(?:https?://)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?:[/:]\S*)?$", re.I)


def looks_like_host(value):
    """True for 'example.com.au' or 'https://example.com/x', not for 'H.J. Langdon & Co Pty Ltd'."""
    return bool(value) and bool(HOST_RE.match(value))


def defang(host):
    """example.com.au -> example[.]com[.]au, so Slack doesn't make it a link."""
    return host.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


KINDS = {"rss": RssSource, "ironsights": IronSightsBreaches, "kev": KevSource, "acsc": AcscSource,
         "ransomware_live": RansomwareLiveClaims}


def build_sources(cfg, env=None):
    acfg = cfg["alerts"]
    http_cfg = {**cfg.get("http", {}), **acfg.get("http", {})}
    from .vendors import VENDOR_KINDS  # here, not at the top: vendors imports this module
    kinds = {**KINDS, **VENDOR_KINDS}
    out = []
    for name, scfg in acfg["sources"].items():
        if not scfg.get("enabled", True):
            continue
        kind = scfg.get("type", "rss")
        if kind not in kinds:
            raise ValueError(f"alerts.sources.{name}: unknown type {kind!r}")
        src_http = {**http_cfg, **scfg.get("http", {})}
        out.append(kinds[kind](name, scfg, src_http, env))
    return out
