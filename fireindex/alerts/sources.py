"""Alert sources. Each one turns a feed into a list of Alert objects.

To add a source: write a class with `name` and `fetch(cfg) -> list[Alert]`
(or reuse RssSource with a `format` function), register it in KINDS, and list it
under alerts.sources in config.yaml. Each alert needs an id that is stable
across runs; that's what stops it being posted twice.
"""
import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

import feedparser

from ..sources.common import SourceError, http_get
from ..sources.breaches import STATUS_SUFFIX, _field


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


class RssSource:
    """Generic RSS/Atom source: one alert per entry, keyed by guid (or link)."""

    def __init__(self, name, scfg, http_cfg):
        self.name = name
        self.cfg = scfg
        self.http_cfg = http_cfg
        self.url = scfg["url"]
        self.kind = scfg.get("kind", "New item")

    def fetch(self):
        resp = http_get(self.url, http_cfg=self.http_cfg, name=self.name)
        return self.parse(resp.content)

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
        return Alert(self.name, uid, self.kind, org, published, "\n".join(lines), link,
                     {"status": status, "sector": sector})


KINDS = {"rss": RssSource, "ironsights": IronSightsBreaches}


def build_sources(cfg):
    acfg = cfg["alerts"]
    http_cfg = {**cfg.get("http", {}), **acfg.get("http", {})}
    out = []
    for name, scfg in acfg["sources"].items():
        if not scfg.get("enabled", True):
            continue
        kind = scfg.get("type", "rss")
        if kind not in KINDS:
            raise ValueError(f"alerts.sources.{name}: unknown type {kind!r}")
        out.append(KINDS[kind](name, scfg, http_cfg))
    return out
