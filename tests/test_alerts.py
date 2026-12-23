"""Alerts job: parsing, formatting and once-only posting. No live calls."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from conftest import load_bytes

from fireindex.alerts import main as alerts
from fireindex.alerts.sources import AcscSource, IronSightsBreaches, KevSource, build_sources

NOW = datetime(2026, 12, 12, 3, 0, tzinfo=timezone.utc)


def source(cfg):
    return IronSightsBreaches("au_breaches", cfg["alerts"]["sources"]["au_breaches"], cfg["http"])


def test_parse_ironsights(cfg):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    assert [a.id for a in items] == ["breach:aaaa-1111", "breach:bbbb-2222", "breach:cccc-3333"]
    a = items[0]
    assert a.key == "au_breaches:breach:aaaa-1111"
    assert a.title == "Example Retail & Co"
    assert a.meta == {"status": "confirmed", "sector": "Retail & consumer"}
    first, story, facts, link = a.text.split("\n")
    assert first == ":rotating_light: *New Australian data breach: Example Retail &amp; Co* (Confirmed)"
    assert "emails &amp; dates of birth" in story and "Sector" not in story
    assert facts == ("_Sector: Retail &amp; consumer · Affected: About 12,000 customers · "
                     "Reported by: iTnews; company notice_")
    assert link == "<https://ironsights.com.au/australian-data-breach-tracker|More on IronSights>"
    claimed = items[1].text
    assert claimed.startswith(":skull: *New Australian data breach: Sample Health* (Claimed)")
    assert "Threat actor: ExampleGroup" in claimed


def test_build_sources(cfg):
    names = [s.name for s in build_sources(cfg)]
    assert names[0] == "au_breaches" and {"kev", "acsc"} <= set(names)


class FakeSource:
    def __init__(self, items=None, error=None, name="au_breaches", channel_env=None, optional=False):
        self.name, self.items, self.error = name, items, error
        self.channel_env, self.optional = channel_env, optional

    def fetch(self):
        if self.error:
            raise self.error
        return self.items


def run(cfg, tmp_path, monkeypatch, items=None, error=None, **kw):
    sources = kw.get("sources") or [FakeSource(items, error)]
    monkeypatch.setattr(alerts, "build_sources", lambda c, env=None: sources)
    args = SimpleNamespace(dry_run=kw.get("dry_run", False), post_latest=kw.get("post_latest", 0),
                           state=tmp_path / "seen.json", only=kw.get("only", ""), skip=kw.get("skip"))
    posted, channels = [], []

    def record(text, channel):
        posted.append(text)
        channels.append(channel)

    env = kw.get("env", {"SLACK_BOT_TOKEN": "x", "SLACK_CHANNEL_ID": "C1"})
    code, changed = alerts.run(cfg, args, env, now=NOW, post=kw.get("post", record))
    if kw.get("with_channels"):
        return code, changed, posted, args.state, channels
    return code, changed, posted, args.state


def test_first_run_seeds_without_posting(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    code, changed, posted, state = run(cfg, tmp_path, monkeypatch, items)
    assert (code, changed, posted) == (0, True, [])
    seen = json.loads(state.read_text())["seen"]
    assert len(seen) == 4 and "au_breaches:_seeded" in seen  # 3 items + the seeded marker
    # Nothing new on the next run: no post, no state change (so no commit)
    code, changed, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert (code, changed, posted) == (0, False, [])


def test_new_items_posted_once_oldest_first(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[2:])            # seed with the old one only
    code, changed, posted, state = run(cfg, tmp_path, monkeypatch, items)
    assert code == 0 and changed
    assert "Sample Health" in posted[0] and "Example Retail" in posted[1] and len(posted) == 2
    _, _, again, _ = run(cfg, tmp_path, monkeypatch, items)
    assert again == []


def test_stale_items_recorded_not_posted(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[:1])
    old = items[2]  # 2 Nov: older than max_age_days
    _, changed, posted, state = run(cfg, tmp_path, monkeypatch, items[:1] + [old])
    assert changed and posted == []
    assert "au_breaches:breach:cccc-3333" in json.loads(state.read_text())["seen"]


def test_failed_post_is_retried_next_run(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[2:])

    def boom(text, channel):
        raise RuntimeError("Slack post failed: channel_not_found")

    code, _, _, _ = run(cfg, tmp_path, monkeypatch, items, post=boom)
    assert code == 1
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert len(posted) == 2


def test_post_limit(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[2:])
    cfg["alerts"]["max_posts_per_run"] = 1
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert len(posted) == 1 and "Sample Health" in posted[0]
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert len(posted) == 1 and "Example Retail" in posted[0]


def test_dry_run_saves_nothing(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    code, changed, posted, state = run(cfg, tmp_path, monkeypatch, items, dry_run=True)
    assert (code, changed, posted) == (0, False, []) and not state.exists()


def test_post_latest_reposts_for_testing(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items)
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items, post_latest=1)
    assert len(posted) == 1 and "Example Retail" in posted[0]


def test_source_down_fails_only_after_threshold(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items)
    cfg["alerts"]["fail_after"] = 2
    code, changed, _, state = run(cfg, tmp_path, monkeypatch, error=RuntimeError("HTTP 503"))
    assert code == 0 and changed
    code, _, _, _ = run(cfg, tmp_path, monkeypatch, error=RuntimeError("HTTP 503"))
    assert code == 1
    code, changed, _, state = run(cfg, tmp_path, monkeypatch, items)
    assert code == 0 and changed and json.loads(state.read_text())["failures"] == {}


# --- CISA KEV and ACSC (advisories channel) ---------------------------------

def kev_source(cfg):
    return KevSource("kev", cfg["alerts"]["sources"]["kev"], cfg["http"])


def test_parse_kev(cfg):
    from conftest import load_json
    data = load_json("kev.json")
    items = kev_source(cfg).parse(data, today=NOW.date())
    ids = [a.id for a in items]
    assert ids and len(ids) == len(set(ids))
    a = next(a for a in items if a.id == "CVE-2026-1234")
    assert a.key == "kev:CVE-2026-1234"
    first = a.text.split("\n")[0]
    assert first.startswith(":warning: *Added to CISA KEV: <https://nvd.nist.gov/vuln/detail/CVE-2026-1234|CVE-2026-1234>*")
    assert "Known ransomware use" in a.text and "US federal fix-by: 2026-12-30" in a.text
    # 9 Dec midnight US Eastern = 05:00 UTC
    assert a.published == datetime(2026, 12, 9, 5, 0, tzinfo=timezone.utc)
    # Entries older than recent_days are left out
    assert all((NOW.date() - x.published.date()).days <= 31 for x in items)


def test_kev_recent_days_cutoff(cfg):
    data = {"vulnerabilities": [
        {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-10", "vendorProject": "A", "product": "B"},
        {"cveID": "CVE-2025-0002", "dateAdded": "2025-06-01", "vendorProject": "C", "product": "D"},
        {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-10"},  # duplicate
        {"cveID": "CVE-2026-0003", "dateAdded": "bad"},
    ]}
    items = kev_source(cfg).parse(data, today=NOW.date())
    assert [a.id for a in items] == ["CVE-2026-0001"]
    assert "Known ransomware use" not in items[0].text


def test_parse_acsc_merges_and_dedupes(cfg):
    src = AcscSource("acsc", cfg["alerts"]["sources"]["acsc"], cfg["http"])
    raw = {"alert": load_bytes("acsc_alerts.xml"), "advisory": load_bytes("acsc_advisories.xml")}
    items = src.parse(raw)
    links = [a.link for a in items]
    assert len(links) == len(set(links))
    crit = next(a for a in items if a.title.startswith("CRITICAL ALERT"))
    assert crit.meta == {"kind": "alert", "critical": True}
    assert crit.text.startswith(":rotating_light: *ACSC alert: <https://www.cyber.gov.au/")
    assert any(a.meta["kind"] == "advisory" for a in items)
    # Same feed again (e.g. an item in both feeds) is not duplicated
    assert len(src.parse({"alert": raw["alert"], "alert2": raw["alert"]})) == len(src.parse({"alert": raw["alert"]}))


def test_opt_in_channel_unset_skips_source(cfg, tmp_path, monkeypatch):
    src = FakeSource([], name="kev", channel_env="SLACK_ADVISORIES_CHANNEL_ID")
    src.fetch = lambda: (_ for _ in ()).throw(AssertionError("should not fetch"))
    code, changed, posted, _ = run(cfg, tmp_path, monkeypatch, sources=[src])
    assert (code, changed, posted) == (0, False, [])


def test_sources_post_to_their_own_channel(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    kev_items = kev_source(cfg).parse({"vulnerabilities": [
        {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-11", "vendorProject": "A", "product": "B"}]},
        today=NOW.date())
    breaches = FakeSource(items)
    kev = FakeSource(kev_items, name="kev", channel_env="SLACK_ADVISORIES_CHANNEL_ID")
    env = {"SLACK_BOT_TOKEN": "x", "SLACK_CHANNEL_ID": "C1", "SLACK_ALERTS_CHANNEL_ID": "C2",
           "SLACK_ADVISORIES_CHANNEL_ID": "C3"}
    # Seed with older items only, then everything is new
    breaches.items, kev.items = items[2:], []
    run(cfg, tmp_path, monkeypatch, sources=[breaches, kev], env=env)
    kev.items = [FakeAlert("kev", "seed")]  # make kev a known source
    run(cfg, tmp_path, monkeypatch, sources=[breaches, kev], env=env)
    breaches.items, kev.items = items, kev_items + [FakeAlert("kev", "seed")]
    _, _, posted, _, channels = run(cfg, tmp_path, monkeypatch, sources=[breaches, kev], env=env,
                                    with_channels=True)
    assert channels == ["C2", "C2", "C3"]
    assert "CVE-2026-0001" in posted[2]


class FakeAlert:
    def __init__(self, source, id):
        self.source, self.id, self.text = source, id, id
        self.published = datetime(2026, 12, 1, tzinfo=timezone.utc)

    @property
    def key(self):
        return f"{self.source}:{self.id}"


def test_optional_source_failure_never_fails_or_changes_state(cfg, tmp_path, monkeypatch):
    cfg["alerts"]["fail_after"] = 1
    src = FakeSource(error=RuntimeError("HTTP 403"), name="acsc", optional=True)
    code, changed, _, _ = run(cfg, tmp_path, monkeypatch, sources=[src])
    assert (code, changed) == (0, False)


def test_feeds_that_block_github_runners_are_optional(cfg):
    sources = cfg["alerts"]["sources"]
    assert sources["acsc"]["optional"] and sources["f5_labs"]["optional"]


def test_only_and_skip(cfg, tmp_path, monkeypatch):
    a = FakeSource(error=RuntimeError("down"), name="a")
    b = FakeSource(error=RuntimeError("down"), name="b")
    _, _, _, state = run(cfg, tmp_path, monkeypatch, sources=[a, b], only="b")
    assert list(json.loads(state.read_text())["failures"]) == ["b"]
    state.unlink()
    _, _, _, state = run(cfg, tmp_path, monkeypatch, sources=[a, b], skip="b")
    assert list(json.loads(state.read_text())["failures"]) == ["a"]
    state.unlink()
    # ALERTS_SKIP from the environment when --skip isn't given
    _, _, _, state = run(cfg, tmp_path, monkeypatch, sources=[a, b],
                         env={"SLACK_BOT_TOKEN": "x", "SLACK_CHANNEL_ID": "C1", "ALERTS_SKIP": "a"})
    assert list(json.loads(state.read_text())["failures"]) == ["b"]


# --- ransomware.live claims against Australian organisations -----------------

def rl_source(cfg, env=None):
    from fireindex.alerts.sources import RansomwareLiveClaims
    return RansomwareLiveClaims("au_ransomware", cfg["alerts"]["sources"]["au_ransomware"], cfg["http"], env)


def test_parse_ransomware_claims_au_only(cfg):
    from conftest import load_json
    records = load_json("ransomware_victims.json")["victims"]
    items = rl_source(cfg).parse(records, now=NOW)
    assert [a.title for a in items] == ["Example Pty Ltd", "Southern Widgets"]
    a = items[0]
    assert a.key == "au_ransomware:dmljdGltMUBha2lyYQ=="
    head, facts, tail = a.text.split("\n")
    assert head == ":skull: *Ransomware claim: Example Pty Ltd* (claimed by akira)"
    assert facts == "_Sector: Construction · Website: example[.]com[.]au · Listed: 09 Dec 2026_"
    assert tail == ("<https://www.ransomware.live/id/dmljdGltMUBha2lyYQ==|View on Ransomware.live> · "
                    "Leak-site claims are unverified. Source: Ransomware.live")
    assert "claimed by lockbit5" in items[1].text


def test_ransomware_claims_recent_days_and_description(cfg):
    records = [
        {"id": "old", "victim": "Old Co", "group": "x", "country": "AU", "discovered": "2026-09-01 00:00:00"},
        {"id": "new", "victim": "New Co", "group": "y", "country": "au", "discovered": "2026-12-11 00:00:00",
         "description": "Claims <b>200 GB</b> of data", "activity": "Not Found"},
    ]
    items = rl_source(cfg).parse(records, now=NOW)
    assert [a.id for a in items] == ["new"]
    assert "Claims 200 GB of data" in items[0].text and "Sector" not in items[0].text


def test_ransomware_claims_need_key(cfg):
    import pytest
    from fireindex.sources.common import SourceError
    with pytest.raises(SourceError):
        rl_source(cfg, env={}).fetch(now=NOW)


def test_ransomware_claims_fetch_months(cfg, monkeypatch):
    from fireindex.alerts import sources as srcmod
    calls = []

    class Resp:
        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

    def fake_get(url, params=None, headers=None, http_cfg=None, name=""):
        calls.append((params["year"], params["month"], headers["X-API-KEY"]))
        return Resp({"victims": [{"id": f"{params['month']}", "victim": "Co", "group": "g",
                                  "country": "AU", "discovered": "2026-12-10 00:00:00"}]})

    monkeypatch.setattr(srcmod, "http_get", fake_get)
    items = rl_source(cfg, env={"RANSOMWARE_LIVE_API_KEY": "k"}).fetch(now=NOW)
    assert calls == [(2026, 11, "k"), (2026, 12, "k")]
    assert len(items) == 2


def test_ransomware_claims_website_must_be_a_host(cfg):
    from fireindex.alerts.sources import looks_like_host
    assert looks_like_host("example.com.au") and looks_like_host("https://www.example.com/about")
    assert not looks_like_host("H.J. Langdon & Co Pty Ltd") and not looks_like_host("")
    records = [{"id": "x", "victim": "H.J. Langdon & Co Pty Ltd", "group": "aurora", "country": "AU",
                "discovered": "2026-12-11 00:00:00", "website": "H.J. Langdon & Co Pty Ltd",
                "permalink": "https://www.ransomware.live/id/eA"}]
    text = rl_source(cfg).parse(records, now=NOW)[0].text
    assert "Website" not in text and "<https://www.ransomware.live/id/eA|View on Ransomware.live>" in text
