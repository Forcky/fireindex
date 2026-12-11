import pytest

from fireindex.scoring import TooManyFailures, acsc_score, combine, normalise, percentile
from fireindex.sources.common import Item


@pytest.fixture
def n(cfg):
    return cfg["normalise"]




def test_percentile_matches_numpy_linear():
    assert percentile([1, 2, 3, 4], 50) == 2.5
    assert percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 90) == pytest.approx(9.1)
    assert percentile([7], 90) == 7


def test_anchor_points(n):
    base = list(range(1, 101))  # median 50.5, p90 90.1
    med, p90 = percentile(base, 50), percentile(base, 90)
    assert normalise(0, base, n) == 0
    assert normalise(med, base, n) == pytest.approx(3.5)
    assert normalise(p90, base, n) == pytest.approx(7.0)
    assert normalise(med + 2 * (p90 - med), base, n) == pytest.approx(10.0)
    # halfway between anchors is linear
    assert normalise(med / 2, base, n) == pytest.approx(1.75)
    assert normalise((med + p90) / 2, base, n) == pytest.approx(5.25)


def test_huge_outlier_clamps_to_10(n):
    assert normalise(10_000, list(range(1, 101)), n) == 10.0


def test_negative_clamps_to_0(n):
    assert normalise(-5, [1, 2, 3], n) == 0.0


def test_empty_baseline_is_unavailable(n):
    assert normalise(5, [], n) is None


def test_p90_equals_median_uses_min_spread(n):
    base = [4] * 90  # quiet signal: median == p90 == 4
    assert normalise(4, base, n) == pytest.approx(3.5)
    # min_spread 1.0 -> 5 is the effective p90 and 6 is the top
    assert normalise(5, base, n) == pytest.approx(7.0)
    assert normalise(5.5, base, n) == pytest.approx(8.5)
    assert normalise(6, base, n) == pytest.approx(10.0)


def test_all_zero_baseline(n):
    base = [0] * 90
    assert normalise(0, base, n) == 0.0
    assert normalise(1, base, n) == pytest.approx(7.0)  # 0 is the median, 1 the guarded p90
    assert normalise(0.5, base, n) == pytest.approx(5.25)
    assert normalise(2, base, n) == pytest.approx(10.0)


def test_acsc_rule(cfg):
    a = cfg["acsc"]
    assert acsc_score([], a) == (0.0, False)
    assert acsc_score([Item("Advisory one")], a) == (3.0, False)
    assert acsc_score([Item("a"), Item("b"), Item("c")], a) == (6.0, False)  # capped
    assert acsc_score([Item("critical alert: thing")], a) == (10.0, True)
    assert acsc_score([Item("Not a CRITICAL ALERT")], a) == (3.0, False)  # must *start* with it


def test_weighted_sum(cfg):
    f = combine({"kev": 8.2, "ransomware": 6.1, "breaches": 5.0, "acsc": 3.0, "nvd": 4.4}, cfg)
    # 0.30*8.2 + 0.20*6.1 + 0.20*5 + 0.15*3 + 0.15*4.4 = 2.46 + 1.22 + 1.0 + 0.45 + 0.66 = 5.79
    assert f.score == 5.8
    assert f.band == "Running hot"
    assert f.unavailable == []


def test_one_failure_renormalises(cfg):
    f = combine({"kev": None, "ransomware": 5.0, "breaches": 5.0, "acsc": 5.0, "nvd": 5.0}, cfg)
    assert f.score == 5.0
    assert f.unavailable == ["kev"]
    assert sum(f.weights_used.values()) == pytest.approx(1.0)
    assert f.weights_used["ransomware"] == pytest.approx(0.20 / 0.70)
    f = combine({"kev": 10.0, "ransomware": 0.0, "breaches": 0.0, "acsc": None, "nvd": 0.0}, cfg)
    assert f.score == pytest.approx(round(10 * 0.30 / 0.85, 1))


def test_two_failures_raise(cfg):
    with pytest.raises(TooManyFailures):
        combine({"kev": None, "ransomware": None, "breaches": 5.0, "acsc": 5.0, "nvd": 5.0}, cfg)


def test_acsc_floor(cfg):
    f = combine({"kev": 1.0, "ransomware": 1.0, "breaches": 1.0, "acsc": 10.0, "nvd": 1.0}, cfg, acsc_critical=True)
    assert f.score == 7.0 and f.floor_applied and f.band == "On fire"
    # floor only lifts, never lowers
    f = combine({"kev": 9.0, "ransomware": 9.0, "breaches": 9.0, "acsc": 10.0, "nvd": 9.0}, cfg, acsc_critical=True)
    assert f.score == 9.2 and not f.floor_applied


@pytest.mark.parametrize("score,band", [
    (0.0, "Calm"), (2.9, "Calm"), (3.0, "Smouldering"), (4.9, "Smouldering"),
    (5.0, "Running hot"), (6.9, "Running hot"), (7.0, "On fire"), (8.9, "On fire"),
    (9.0, "Dumpster fire"), (10.0, "Dumpster fire"),
])
def test_band_boundaries(cfg, score, band):
    f = combine({n: score for n in ("kev", "ransomware", "breaches", "acsc", "nvd")}, cfg)
    assert f.score == score
    assert f.band == band


def test_rounding_happens_before_banding(cfg):
    # 2.96 rounds to 3.0, which is Smouldering, not Calm
    f = combine({n: 2.96 for n in ("kev", "ransomware", "breaches", "acsc", "nvd")}, cfg)
    assert f.score == 3.0 and f.band == "Smouldering"


def test_weights_must_sum_to_one(tmp_path):
    from fireindex.config import load_config
    p = tmp_path / "c.yaml"
    p.write_text("weights: {kev: 0.5, ransomware: 0.3, breaches: 0.1, acsc: 0.2, nvd: 0.15}\n")
    with pytest.raises(ValueError):
        load_config(p)


def test_optional_source_does_not_count_towards_failures(cfg):
    f = combine({"kev": None, "ransomware": 5.0, "breaches": 5.0, "acsc": None, "nvd": 5.0}, cfg)
    assert f.unavailable == ["kev", "acsc"] and f.score == 5.0
    with pytest.raises(TooManyFailures):
        combine({"kev": None, "ransomware": None, "breaches": 5.0, "acsc": None, "nvd": 5.0}, cfg)
