"""Parser tests against saved sample responses. No live calls."""
from datetime import timedelta

from conftest import load_bytes, load_json

from fireindex.sources import acsc, kev, nvd, ransomware
from fireindex.sources.common import make_windows


def test_kev(cfg, windows):
    current, baseline = windows
    entries = kev.parse(load_json("kev.json"))
    assert len(entries) == 4  # bad date skipped
    r = kev.compute(entries, current, baseline, cfg)
    # window covers US Eastern dates 8 and 9 Dec: 1234 (ransomware, counts 2), 2222, 3333
    assert r.raw == 4
    assert r.extra == {"adds": 3, "ransomware_linked": 1}
    assert r.items[0].title in ("CVE-2026-1234 Fortinet FortiOS", "CVE-2026-2222 Microsoft Windows")
    assert len(r.baseline) == 90
    # Cisco (20 Nov, ransomware) shows up in the baseline windows that cover 20 Nov ET
    assert r.baseline[0] == 1  # the window a day earlier covers ET dates 7-8 Dec: only 3333
    assert 2 in r.baseline


def test_kev_monday_window_spans_weekend(cfg, run_utc):
    current, baseline = make_windows(run_utc, 72, 90)
    r = kev.compute(kev.parse(load_json("kev.json")), current, baseline, cfg)
    assert r.raw == 4


def test_ransomware(cfg, windows):
    current, baseline = windows
    victims = ransomware.parse(ransomware._records(load_json("ransomware_victims.json")))
    assert len(victims) == 4  # duplicate and dateless records dropped
    r = ransomware.compute(victims, current, baseline, cfg)
    assert r.extra["posts"] == 3
    assert r.extra["home"] == 2
    assert r.raw == 5  # 1 US + 2 AU counted double
    assert {i.title for i in r.items} == {"Example Pty Ltd (akira)", "Southern Widgets (lockbit5)"}
    assert len(r.baseline) == 90
    assert r.baseline[6] == 1  # the German post on 2 Dec falls in the window a week earlier


def test_ransomware_accepts_bare_list():
    assert ransomware._records([{"victim": "x"}]) == [{"victim": "x"}]


def test_months_between(run_utc):
    months = list(ransomware.months_between(run_utc - timedelta(days=93), run_utc))
    assert months == [(2026, 9), (2026, 10), (2026, 11), (2026, 12)]


def test_acsc(cfg, windows):
    current, _ = windows
    entries = acsc.parse({"alert": load_bytes("acsc_alerts.xml"), "advisory": load_bytes("acsc_advisories.xml")})
    assert len(entries) == 3  # duplicate link (trailing slash) merged
    r = acsc.compute(entries, current)
    assert r.raw == 2
    titles = [i.title for i in r.items]
    assert titles[0].startswith("CRITICAL ALERT")
    assert "Mitigating threats to & from edge devices" in titles
    assert r.items[0].link.startswith("https://www.cyber.gov.au/")
    assert r.items[0].kind == "alert"


def test_nvd(cfg, windows):
    current, baseline = windows
    cves = nvd.parse([load_json("nvd_v3.json"), load_json("nvd_v4.json")])
    # 9004: CNA says critical but NVD says high, so NVD wins; 9005 has no score
    assert set(cves) == {"CVE-2026-9001", "CVE-2026-9002", "CVE-2026-9003", "CVE-2026-8000"}
    assert "CVE-2026-9004" in nvd.parse([load_json("nvd_v3.json")], rule="any")
    r = nvd.compute(cves, current, baseline)
    assert r.raw == 3  # 9001 de-duplicated across v3 and v4
    assert r.items[0].title == "CVE-2026-9003"
    assert sum(r.baseline) >= 1  # 8000 on 15 Nov


def test_affected_people():
    from fireindex.sources.breaches import affected_people
    assert affected_people("About 5 million customers and 335,000 current and former staff") == 5_335_000
    assert affected_people("Claimed: about 350 staff records and about 11,500 laboratory request rows") == 350
    assert affected_people("Five physical servers compromised; number of customers affected not disclosed") is None
    assert affected_people("Not disclosed") is None
    assert affected_people("12.9M customer records") == 12_900_000
    assert affected_people("about 15,000 files") is None


def test_breaches(cfg, run_utc):
    import pytest
    from fireindex.sources import breaches
    from fireindex.sources.common import SourceError

    entries = breaches.parse(load_bytes("breaches.xml"))
    assert [e["org"] for e in entries][:2] == ["4WD Supacentre", "Australia Post"]
    assert entries[0]["status"] == "confirmed" and entries[2]["status"] == "investigating"
    assert entries[1]["people"] == 5_335_000
    b = cfg["breaches"]
    assert breaches.impact(entries[0], b) == 3.0   # undisclosed 1.5 x card details 2
    assert breaches.impact(entries[1], b) == 5.0   # 5M+ people, names/addresses only

    current, baseline = make_windows(run_utc, 24, 90)
    r = breaches.compute(entries, current, baseline, cfg)
    assert r.raw == 3.0  # window covers Sydney dates 9-10 Dec: only 4WD Supacentre
    current, baseline = make_windows(run_utc, 336, 90)
    r = breaches.compute(entries, current, baseline, cfg)
    assert r.extra["breaches"] == 3 and r.extra["mega"] == 1
    assert [i.title for i in r.items][0] == "Australia Post"  # biggest first
    assert r.raw == 5.0 + 3.0 + 2.0  # pathology: 350 people -> 1 point, x2 for health data
    # only windows starting on/after 2 Oct (oldest entry) are used
    assert r.extra["since"] == "2026-10-02"
    assert len(r.baseline) == r.extra["baseline_windows"] < 90

    with pytest.raises(SourceError):
        breaches.compute(entries[:2], current, baseline, cfg)  # history too short for a baseline


def test_affected_people_takes_largest_alternative():
    from fireindex.sources.breaches import affected_people
    text = ("Database holds about 14 million Australian member and customer records (company figure); "
            "seller claims 10.3 million customers (claimed, unverified)")
    assert affected_people(text) == 14_000_000


def test_sensitive_ignores_denials_and_substrings(cfg):
    from fireindex.sources.breaches import sensitive_hits
    b = cfg["breaches"]
    assert sensitive_hits("Customer data was limited to names. It says no banking, card or identity "
                          "document data was involved.", b) == []
    assert sensitive_hits("Woolworths says cyber criminals accessed records; card, bank and password "
                          "data were not affected.", b) == []
    assert sensitive_hits("PetSure, which handles claims for Medibank, confirmed access.", b) == []
    assert sensitive_hits("Passport numbers and Medicare details were taken.", b) == ["passport", "medicare"]
    assert sensitive_hits("Banking details exposed.\n\nSector: Health · Type: x", b) == ["bank"]


def test_subset_count_with_undisclosed_total_is_undisclosed():
    from fireindex.sources.breaches import affected_people
    assert affected_people("Total not disclosed; bank account or card details of 53 patients") is None


def test_org_name_does_not_trigger_keywords(cfg):
    from fireindex.sources.breaches import sensitive_hits
    b = cfg["breaches"]
    desc = "4Cyte Pathology is investigating. There is no evidence patient test results were accessed."
    assert sensitive_hits(desc, b, "4Cyte Pathology") == []
    assert sensitive_hits("Estia Health (aged care) says 15,000 files were taken.", b,
                          "Estia Health (aged care)") == []
    assert sensitive_hits("Estia Health says health records were taken.", b, "Estia Health") == ["health"]


def test_nvd_lag_shifts_windows(cfg, windows):
    current, baseline = windows
    cves = nvd.parse([load_json("nvd_v3.json"), load_json("nvd_v4.json")])
    r = nvd.compute(cves, current, baseline, lag_days=21)
    assert r.raw == 0  # fixture CVEs are all newer than 21 days before the run, except 8000
    assert r.extra["lag_days"] == 21
    r = nvd.compute(cves, current, baseline, lag_days=24)  # window now covers 15 Nov
    assert r.raw == 1 and r.items[0].title == "CVE-2026-8000"


def test_nvd_chunks(run_utc):
    start = run_utc - timedelta(days=125)
    parts = list(nvd.chunks(start, run_utc))
    assert len(parts) == 2 and parts[0][0] == start and parts[-1][1] == run_utc
    assert all((b - a).days <= 120 for a, b in parts)
