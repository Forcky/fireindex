"""Vendor security advisories and research blogs for the advisories channel.

Microsoft, Palo Alto Networks, Fortinet, F5 and Citrix. All free, public feeds:

- Microsoft: the MSRC CVRF API. One post per Patch Tuesday (counts, critical and
  exploited CVEs), plus a post when an out-of-band CVE marked "Exploited: Yes"
  is added to the month afterwards. The per-CVE RSS feed is far too busy.
- Palo Alto Networks: security.paloaltonetworks.com RSS (severity is in the title).
- Fortinet: FortiGuard PSIRT RSS (CVSS score is in the summary).
- F5: MyF5's "new and updated articles" RSS, filtered to Security Advisory. Most
  of those are third-party components in F5 products (glibc, OpenSSH, ...), so
  config keeps only titles naming F5 products (`include`).
- Citrix/NetScaler: the old support.citrix.com RSS feed died in 2024, so bulletins
  come from NVD: CVEs filed by Citrix's CNAs, grouped by the CTX bulletin they cite.
- Research blogs (Microsoft Threat Intelligence, Unit 42, FortiGuard Labs, F5 Labs):
  ResearchBlog, a plain RSS source with tidier summaries.
"""
import re
import uuid
from datetime import datetime, timedelta, timezone

from ..sources.common import SourceError, http_get, parse_ts
from .sources import SEVERITY_RANK, Alert, RssSource, Source, clean, shorten, slack_escape

SEVERITY_EMOJI = {4: ":rotating_light:", 3: ":warning:"}
DEFAULT_EMOJI = ":shield:"


def rank(severity):
    return SEVERITY_RANK.get((severity or "").strip().lower(), -1)


def cvss_severity(score):
    if score is None:
        return ""
    return ("Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4
            else "Low" if score > 0 else "None")


def advisory_alert(src, uid, title, published, link, severity="", summary="", facts=(), meta=None):
    """Common layout: emoji + vendor label + linked title (+ severity), summary, facts line."""
    r = rank(severity)
    emoji = SEVERITY_EMOJI.get(r, src.cfg.get("emoji", DEFAULT_EMOJI))
    head = f"<{link}|{slack_escape(title)}>" if link else slack_escape(title)
    first = f"{emoji} *{slack_escape(src.kind)}: {head}*"
    if severity:
        first += f" ({slack_escape(severity.capitalize())})"
    lines = [first]
    if summary:
        lines.append(slack_escape(shorten(summary, src.cfg.get("max_summary_chars", 400))))
    facts = [f for f in facts if f]
    if facts:
        lines.append("_" + slack_escape(" · ".join(facts)) + "_")
    meta = {**(meta or {}), "severity": severity, "rank": r}
    return Alert(src.name, uid, src.kind, title, published, "\n".join(lines), link, meta)


class PaloAltoAdvisories(RssSource):
    """security.paloaltonetworks.com/rss.xml. Titles end "(Severity: HIGH)"; no summary."""

    SEV = re.compile(r"\s*\(Severity:\s*([A-Za-z]+)\)\s*$")

    def build(self, e, uid, published):
        title = (e.get("title") or "").strip()
        m = self.SEV.search(title)
        severity = m.group(1) if m else ""
        title = self.SEV.sub("", title)
        return advisory_alert(self, uid, title, published, e.get("link") or "", severity)


class FortinetPsirt(RssSource):
    """FortiGuard PSIRT advisories. The summary starts with "CVSSv3 Score: 7.5", then
    the description (which names the affected products), then maybe "Revised on …"."""

    CVSS = re.compile(r"CVSS(?:v\d)?\s*Score:\s*([\d.]+)", re.I)
    FGIR = re.compile(r"FG-IR-\d+-\d+")

    def build(self, e, uid, published):
        title = (e.get("title") or "").strip()
        link = e.get("link") or ""
        m = self.FGIR.search(link) or self.FGIR.search(uid)
        fgir = m.group(0) if m else ""
        text = clean(e.get("summary") or "")
        score_m = self.CVSS.search(text)
        score = float(score_m.group(1)) if score_m else None
        desc = self.CVSS.sub("", text)
        desc = re.split(r"\n\s*Revised on", desc)[0].strip()
        label = f"{fgir}: {title}" if fgir else title
        facts = [f"CVSS {score:g}" if score is not None else ""]
        return advisory_alert(self, fgir or uid, label, published, link, cvss_severity(score),
                              desc, facts, {"cvss": score})


class F5Advisories(RssSource):
    """MyF5 security advisories (support.apis.f5.com v4 RSS). The feed needs a
    date range and a request id, so the URL is built per run. Links carry
    utm tags, which are dropped; the K-number is the id."""

    KNUM = re.compile(r"\b(K\d+)\b")

    def fetch(self):
        today = datetime.now(timezone.utc).date()
        start = today - timedelta(days=int(self.cfg.get("lookback_days", 30)))
        params = {**self.cfg.get("params", {}),
                  "lastPublishedDateStart": start.isoformat(),
                  "firstPublishedDateEnd": (today + timedelta(days=1)).isoformat(),
                  "requestid": str(uuid.uuid4())}
        resp = http_get(self.url, params=params, http_cfg=self.http_cfg, name=self.name)
        return self.parse(resp.content)

    def build(self, e, uid, published):
        title = (e.get("title") or "").strip()
        link = (e.get("link") or "").split("?")[0]
        m = self.KNUM.search(title) or self.KNUM.search(link)
        knum = m.group(1) if m else uid
        summary = clean(e.get("summary") or "")
        summary = re.sub(r"^Security Advisory Description\s*", "", summary)
        return advisory_alert(self, knum, title, published, link, "", summary)


class ResearchBlog(RssSource):
    """Vendor research blog: title, short summary, no WordPress "appeared first on" line."""

    BOILERPLATE = re.compile(r"\s*The post .*? appeared first on .*$", re.S)

    def build(self, e, uid, published):
        title = (e.get("title") or "").strip()
        link = e.get("link") or ""
        if link.startswith("https://feeds.") and uid.startswith("https://"):
            link = uid  # FortiGuard's feed links go via a tracking redirect; the guid is the article
        summary = self.BOILERPLATE.sub("", clean(e.get("summary") or e.get("description") or ""))
        emoji = self.cfg.get("emoji", ":microscope:")
        head = f"<{link}|{slack_escape(title)}>" if link else slack_escape(title)
        lines = [f"{emoji} *{slack_escape(self.kind)}: {head}*"]
        if summary:
            lines.append(slack_escape(shorten(summary, self.cfg.get("max_summary_chars", 300))))
        return Alert(self.name, uid, self.kind, title, published, "\n".join(lines), link,
                     {"severity": "", "rank": -1})


class MsrcPatchTuesday(Source):
    """Microsoft Security Update Guide, from the MSRC CVRF API.

    Monthly release documents have ids like "2026-Dec". For the newest one:
    - one "release" alert: totals, critical count, exploited and publicly disclosed CVEs;
    - one alert per CVE marked Exploited:Yes that was added to the month more than a
      day after release day (out-of-band fixes for zero-days).
    Only Microsoft-issued CVEs count (the documents also carry Mariner, Chrome, etc.).
    """

    UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
    MONTHLY = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")
    GUIDE = "https://msrc.microsoft.com/update-guide/vulnerability/{}"
    RELEASE_NOTES = "https://msrc.microsoft.com/update-guide/releaseNote/{}"

    def fetch(self):
        hdrs = {"Accept": "application/json"}
        resp = http_get(self.cfg.get("updates_url", self.UPDATES), headers=hdrs,
                        http_cfg=self.http_cfg, name=self.name)
        try:
            updates = resp.json()["value"]
        except (ValueError, KeyError, TypeError) as e:
            raise SourceError(f"{self.name}: unexpected updates JSON") from e
        monthly = [u for u in updates if self.MONTHLY.match(u.get("ID") or "")]
        if not monthly:
            raise SourceError(f"{self.name}: no monthly releases listed")
        latest = max(monthly, key=lambda u: u.get("InitialReleaseDate") or "")
        doc = http_get(latest["CvrfUrl"], headers=hdrs, http_cfg=self.http_cfg, name=self.name)
        try:
            return self.parse(doc.json(), latest)
        except (ValueError, KeyError, TypeError) as e:
            raise SourceError(f"{self.name}: unexpected CVRF JSON") from e

    @staticmethod
    def _threat(v, type_):
        return [t.get("Description", {}).get("Value") or "" for t in v.get("Threats", []) if t.get("Type") == type_]

    @staticmethod
    def _microsoft(v):
        return any(n.get("Type") == 8 and n.get("Value") == "Microsoft" for n in v.get("Notes", []))

    def parse(self, doc, update):
        release_id = update["ID"]
        released = parse_ts(update.get("InitialReleaseDate"))
        title = (doc.get("DocumentTitle") or {}).get("Value") or f"{release_id} Security Updates"
        vulns = []
        for v in doc.get("Vulnerability", []):
            if not self._microsoft(v):
                continue
            sev = max(self._threat(v, 3), key=rank, default="")
            status = " ".join(self._threat(v, 1))
            revs = v.get("RevisionHistory") or [{}]
            vulns.append({
                "cve": v.get("CVE"), "title": (v.get("Title") or {}).get("Value") or "",
                "severity": sev, "exploited": "Exploited:Yes" in status,
                "disclosed": "Publicly Disclosed:Yes" in status,
                "added": parse_ts(revs[0].get("Date")),
            })
        if not vulns:
            raise SourceError(f"{self.name}: no Microsoft CVEs in {release_id}")

        cutoff = released + timedelta(days=1)
        on_release = [v for v in vulns if not v["added"] or v["added"] < cutoff]
        later = [v for v in vulns if v["added"] and v["added"] >= cutoff]
        out = [self.release_alert(release_id, title, released, on_release)]
        for v in later:
            if v["exploited"]:
                out.append(self.exploited_alert(v))
        return out

    def _cve_line(self, v):
        return f"<{self.GUIDE.format(v['cve'])}|{v['cve']}> {slack_escape(v['title'])}"

    def release_alert(self, release_id, title, released, vulns):
        link = self.RELEASE_NOTES.format(release_id)
        crit = [v for v in vulns if rank(v["severity"]) == 4]
        expl = [v for v in vulns if v["exploited"]]
        disc = [v for v in vulns if v["disclosed"] and not v["exploited"]]
        lines = [f":calendar: *Microsoft Patch Tuesday: <{link}|{slack_escape(title)}>*",
                 f"{len(vulns)} Microsoft CVEs: {len(crit)} critical, {len(expl)} exploited, "
                 f"{len(disc)} publicly disclosed."]
        limit = int(self.cfg.get("max_listed", 8))
        for label, group in (("Exploited", expl), ("Publicly disclosed", disc), ("Critical", crit)):
            group = [v for v in group if not (label == "Critical" and v["exploited"])]
            if not group:
                continue
            lines.append(f"*{label}:*")
            lines += [f"• {self._cve_line(v)}" for v in group[:limit]]
            if len(group) > limit:
                lines.append(f"• …and {len(group) - limit} more")
        return Alert(self.name, f"release:{release_id}", "Microsoft Patch Tuesday", title, released,
                     "\n".join(lines), link, {"severity": "", "rank": 4 if expl else 3})

    def exploited_alert(self, v):
        link = self.GUIDE.format(v["cve"])
        lines = [f":rotating_light: *Microsoft out-of-band fix, exploited: <{link}|{v['cve']}>* "
                 f"{slack_escape(v['title'])}"]
        if v["severity"]:
            lines.append(f"_Severity: {slack_escape(v['severity'])}_")
        return Alert(self.name, f"exploited:{v['cve']}", "Microsoft exploited CVE",
                     f"{v['cve']} {v['title']}", v["added"], "\n".join(lines), link,
                     {"severity": v["severity"], "rank": 4})


class NvdBulletins(Source):
    """Vendor bulletins rebuilt from NVD: CVEs filed by the vendor's CNA(s) in the last
    `lookback_days`, grouped by the bulletin URL they reference (one alert per bulletin).
    Used for Citrix/NetScaler, whose RSS feed no longer works."""

    API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_CVE = "https://nvd.nist.gov/vuln/detail/{}"

    def __init__(self, name, scfg, http_cfg, env=None):
        super().__init__(name, scfg, http_cfg, env)
        self.cnas = scfg["source_identifiers"]
        self.bulletin = re.compile(scfg["bulletin_pattern"])
        self.bulletin_url = scfg.get("bulletin_url", "")

    def fetch(self, now=None):
        now = now or datetime.now(timezone.utc)
        start = now - timedelta(days=int(self.cfg.get("lookback_days", 30)))
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        hdrs = {}
        if self.env.get("NVD_API_KEY"):
            hdrs["apiKey"] = self.env["NVD_API_KEY"]
        cves = []
        for cna in self.cnas:
            params = {"sourceIdentifier": cna, "pubStartDate": start.strftime(fmt),
                      "pubEndDate": now.strftime(fmt), "resultsPerPage": 200}
            resp = http_get(self.API, params=params, headers=hdrs, http_cfg=self.http_cfg, name=self.name)
            try:
                cves += [x["cve"] for x in resp.json()["vulnerabilities"]]
            except (ValueError, KeyError, TypeError) as e:
                raise SourceError(f"{self.name}: unexpected NVD JSON") from e
        return self.parse(cves)

    @staticmethod
    def _score(cve):
        best = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            for m in cve.get("metrics", {}).get(key, []):
                s = m.get("cvssData", {}).get("baseScore")
                if s is not None and (best is None or s > best):
                    best = s
            if best is not None:
                return best
        return best

    def parse(self, cves):
        groups = {}
        for c in cves:
            refs = " ".join(r.get("url", "") for r in c.get("references", []))
            m = self.bulletin.search(refs)
            if not m:
                continue
            groups.setdefault(m.group(1), []).append(c)
        out = []
        for bid, items in groups.items():
            items.sort(key=lambda c: c["id"])
            published = min(parse_ts(c.get("published")) for c in items)
            scores = [s for s in (self._score(c) for c in items) if s is not None]
            top = max(scores) if scores else None
            desc = next((d["value"] for d in items[0].get("descriptions", []) if d.get("lang") == "en"), "")
            first_line = desc.strip().split("\n")[0].strip()
            ids = [c["id"] for c in items]
            title = f"{bid}: {', '.join(ids[:4])}" + (f" +{len(ids) - 4} more" if len(ids) > 4 else "")
            link = self.bulletin_url.format(bid) if self.bulletin_url else self.NVD_CVE.format(ids[0])
            summary = first_line
            if len(items) > 1:
                summary = "; ".join(dict.fromkeys(
                    (next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                     .strip().split("\n")[0]) for c in items))
            facts = [f"Highest CVSS {top:g}" if top is not None else "",
                     f"{len(ids)} CVEs" if len(ids) > 1 else ""]
            out.append(advisory_alert(self, bid, title, published, link, cvss_severity(top),
                                      summary, facts, {"cves": ids, "cvss": top}))
        return out


VENDOR_KINDS = {
    "paloalto": PaloAltoAdvisories,
    "fortinet": FortinetPsirt,
    "f5": F5Advisories,
    "research": ResearchBlog,
    "msrc": MsrcPatchTuesday,
    "nvd_bulletins": NvdBulletins,
}
