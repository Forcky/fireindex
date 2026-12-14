"""Vendor advisory and research-blog sources. No live calls."""
import json

from conftest import load_bytes, load_json
from test_alerts import FakeSource, run

from fireindex.alerts import main as alerts
from fireindex.alerts.sources import build_sources
from fireindex.alerts.vendors import (F5Advisories, FortinetPsirt, MsrcPatchTuesday, NvdBulletins,
                                      PaloAltoAdvisories, ResearchBlog)


def src(cfg, name, cls):
    scfg = cfg["alerts"]["sources"][name]
    return cls(name, scfg, cfg["http"])


def test_vendor_sources_registered(cfg):
    names = {s.name: s for s in build_sources(cfg)}
    for n in ("microsoft", "paloalto", "fortinet", "f5", "citrix",
              "ms_threat_intel", "unit42", "fortiguard_labs", "f5_labs"):
        assert n in names
    assert names["paloalto"].channel_env == "SLACK_ADVISORIES_CHANNEL_ID"
    assert names["unit42"].channel_env == ["SLACK_RESEARCH_CHANNEL_ID", "SLACK_ADVISORIES_CHANNEL_ID"]


def test_paloalto_severity_and_filter(cfg):
    s = src(cfg, "paloalto", PaloAltoAdvisories)
    items = s.parse(load_bytes("vendor_paloalto.xml"))
    assert [a.meta["severity"] for a in items] == ["HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
    first = items[0]
    assert first.id == "https://security.paloaltonetworks.com/CVE-2026-0342"
    assert first.title == "CVE-2026-0342 PAN-OS: Improper Signature Validation Vulnerability"
    assert first.text == (":warning: *Palo Alto Networks advisory: <https://security.paloaltonetworks.com/"
                          "CVE-2026-0342|CVE-2026-0342 PAN-OS: Improper Signature Validation Vulnerability>* (High)")
    kept = s.select(items)  # min_severity: medium
    assert [a.meta["severity"] for a in kept] == ["HIGH", "MEDIUM"]


def test_fortinet_cvss_and_description(cfg):
    s = src(cfg, "fortinet", FortinetPsirt)
    items = s.parse(load_bytes("vendor_fortinet.xml"))
    a = items[0]
    assert a.id == "FG-IR-26-290" and a.meta["cvss"] == 9.6 and a.meta["severity"] == "Critical"
    head, desc, facts = a.text.split("\n")
    assert head.startswith(":rotating_light: *Fortinet PSIRT advisory: <https://fortiguard.fortinet.com/psirt/FG-IR-26-290|"
                           "FG-IR-26-290: Authentication bypass in administrative interface>* (Critical)")
    assert "FortiOS &amp; FortiProxy" in desc and "Revised" not in desc and "CVSS" not in desc
    assert facts == "_CVSS 9.6_"
    assert [a.id for a in s.select(items)] == ["FG-IR-26-290", "FG-IR-26-293"]  # 3.4 dropped


def test_f5_keeps_f5_products_only(cfg):
    s = src(cfg, "f5", F5Advisories)
    items = s.select(s.parse(load_bytes("vendor_f5.xml")))
    assert [a.id for a in items] == ["K000163963", "K000163955"]
    a = items[0]
    assert a.link == "https://my.f5.com/manage/s/article/K000163963"
    assert "Security Advisory Description" not in a.text and "BIG-IP APM access policy" in a.text


def test_f5_builds_dated_url(cfg, monkeypatch):
    seen = {}

    class Resp:
        content = load_bytes("vendor_f5.xml")

    def fake_get(url, params=None, **kw):
        seen.update(url=url, params=params)
        return Resp()

    monkeypatch.setattr("fireindex.alerts.vendors.http_get", fake_get)
    s = src(cfg, "f5", F5Advisories)
    assert len(s.fetch()) == 4
    p = seen["params"]
    assert p["documentType"] == "Security Advisory" and p["apikey"]
    assert p["lastPublishedDateStart"] < p["firstPublishedDateEnd"] and len(p["requestid"]) == 36


def test_research_blog_drops_boilerplate(cfg):
    s = src(cfg, "unit42", ResearchBlog)
    (a,) = s.parse(load_bytes("vendor_research.xml"))
    head, summary = a.text.split("\n")
    assert head == (":microscope: *Unit 42 (Palo Alto Networks): <https://unit42.paloaltonetworks.com/"
                    "nemesiis-cve-2026-142748/|NemesIIS: Critical Vulnerabilities in Microsoft IIS Actively Exploited>*")
    assert summary == "Analysis of Microsoft IIS flaws &amp; patching guidance."


def test_msrc_release_summary_and_out_of_band(cfg):
    s = src(cfg, "microsoft", MsrcPatchTuesday)
    update = {"ID": "2026-Dec", "InitialReleaseDate": "2026-12-08T08:00:00Z"}
    items = s.parse(load_json("vendor_msrc_cvrf.json"), update)
    assert [a.id for a in items] == ["release:2026-Dec", "exploited:CVE-2026-1005"]
    text = items[0].text
    # Chrome's CVE isn't Microsoft's; CVE-1005/1006 came out after release day
    assert "4 Microsoft CVEs: 1 critical, 1 exploited, 1 publicly disclosed." in text
    assert "*Exploited:*\n• <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001|CVE-2026-1001>" in text
    assert "*Critical:*\n• <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1002|" in text
    assert "CVE-2026-9999" not in text and "CVE-2026-1005" not in text
    oob = items[1]
    assert oob.text.startswith(":rotating_light: *Microsoft out-of-band fix, exploited: <https://msrc")
    assert oob.published.isoformat() == "2026-12-10T08:00:00+00:00"


def test_citrix_bulletins_grouped_from_nvd(cfg):
    s = src(cfg, "citrix", NvdBulletins)
    cves = [v["cve"] for v in load_json("vendor_nvd_citrix.json")["vulnerabilities"]]
    items = {a.id: a for a in s.parse(cves)}
    assert set(items) == {"CTX697402", "CTX697414"}
    a = items["CTX697402"]
    assert a.title == "CTX697402: CVE-2026-141122, CVE-2026-141123"
    assert a.meta["cvss"] == 9.2 and a.meta["severity"] == "Critical"
    assert a.link == "https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697402"
    assert "NetScaler Console" in a.text and "Memory overflow" in a.text
    assert "_Highest CVSS 9.2 · 2 CVEs_" in a.text
    assert items["CTX697414"].text.split("\n")[1] == "Vulnerability in Citrix SecurAccess Client on Windows."


def test_citrix_fetch_queries_each_cna(cfg, monkeypatch):
    calls = []

    class Resp:
        def json(self):
            return load_json("vendor_nvd_citrix.json")

    def fake_get(url, params=None, headers=None, **kw):
        calls.append((params["sourceIdentifier"], headers))
        return Resp()

    monkeypatch.setattr("fireindex.alerts.vendors.http_get", fake_get)
    s = NvdBulletins("citrix", cfg["alerts"]["sources"]["citrix"], cfg["http"], {"NVD_API_KEY": "k"})
    s.fetch()
    assert [c[0] for c in calls] == ["secure@citrix.com", "50a63c94-1ea7-4568-8c11-eb79e7c5a2b5"]
    assert calls[0][1] == {"apiKey": "k"}


class FilteringFake(FakeSource):
    def __init__(self, real, items, **kw):
        super().__init__(items, name=real.name, channel_env=real.channel_env)
        self.real = real
        self.digest_over = real.digest_over

    def select(self, alerts):
        return self.real.select(alerts)

    def digest(self, alerts):
        return self.real.digest(alerts)


def test_big_batch_posts_one_digest(cfg, tmp_path, monkeypatch):
    real = src(cfg, "fortinet", FortinetPsirt)
    items = real.parse(load_bytes("vendor_fortinet.xml"))
    env = {"SLACK_BOT_TOKEN": "x", "SLACK_ADVISORIES_CHANNEL_ID": "CADV"}
    run(cfg, tmp_path, monkeypatch, sources=[FilteringFake(real, [])], env=env)  # seed (empty)
    real.digest_over = 1
    code, changed, posted, state, chans = run(
        cfg, tmp_path, monkeypatch, sources=[FilteringFake(real, items)], env=env, with_channels=True)
    assert code == 0 and changed and chans == ["CADV"] and len(posted) == 1
    lines = posted[0].split("\n")
    assert lines[0] == ":shield: *Fortinet PSIRT advisory: 2 new*"
    assert lines[1].startswith("• <https://fortiguard.fortinet.com/psirt/FG-IR-26-290|") and lines[1].endswith("(Critical)")
    assert "FG-IR-26-285" not in posted[0]  # below min_severity
    seen = json.loads(state.read_text())["seen"]
    assert "fortinet:FG-IR-26-290" in seen and "fortinet:FG-IR-26-293" in seen
    _, _, again, _ = run(cfg, tmp_path, monkeypatch, sources=[FilteringFake(real, items)], env=env)
    assert again == []


def test_seeded_marker_means_first_match_posts(cfg, tmp_path, monkeypatch):
    """A filtered source with nothing to record on its first run still counts as seeded."""
    real = src(cfg, "paloalto", PaloAltoAdvisories)
    items = real.parse(load_bytes("vendor_paloalto.xml"))
    env = {"SLACK_BOT_TOKEN": "x", "SLACK_ADVISORIES_CHANNEL_ID": "CADV"}
    run(cfg, tmp_path, monkeypatch, sources=[FilteringFake(real, items[2:])], env=env)  # only LOW/INFO
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, sources=[FilteringFake(real, items)], env=env)
    assert len(posted) == 2


def test_research_channel_falls_back_to_advisories():
    s = FakeSource(name="unit42", channel_env=["SLACK_RESEARCH_CHANNEL_ID", "SLACK_ADVISORIES_CHANNEL_ID"])
    assert alerts.channel_for(s, {"SLACK_ADVISORIES_CHANNEL_ID": "CADV"}) == "CADV"
    assert alerts.channel_for(s, {"SLACK_ADVISORIES_CHANNEL_ID": "CADV", "SLACK_RESEARCH_CHANNEL_ID": "CRES"}) == "CRES"
    assert alerts.channel_for(s, {}) is None


def test_research_blog_skips_tracking_redirect(cfg):
    s = src(cfg, "fortiguard_labs", ResearchBlog)
    raw = (b'<?xml version="1.0"?><rss version="2.0"><channel><item><title>T</title>'
           b'<link>https://feeds.fortinet.com/~/976502435/0/fortinet/blog/threat-research~T</link>'
           b'<guid isPermaLink="false">https://www.fortinet.com/blog/threat-research/t</guid>'
           b'<pubDate>Thu, 10 Dec 2026 14:00:00 +0000</pubDate></item></channel></rss>')
    (a,) = s.parse(raw)
    assert a.link == "https://www.fortinet.com/blog/threat-research/t"
