"""Normalisation, weights, the ACSC floor and bands.

Everything here is pure: no network, no clock. All numbers come from config.yaml.
"""
from dataclasses import dataclass, field

from .gauge import band_for

SIGNALS = ("kev", "ransomware", "breaches", "acsc", "nvd")


class TooManyFailures(RuntimeError):
    """Two or more sources failed, so we don't post."""


def percentile(values, q):
    """Linear-interpolated percentile (same as numpy's default), q in 0..100."""
    vals = sorted(values)
    if not vals:
        raise ValueError("empty series")
    if len(vals) == 1:
        return float(vals[0])
    pos = (len(vals) - 1) * q / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(vals) - 1)
    return float(vals[lo] + (vals[hi] - vals[lo]) * (pos - lo))


def normalise(value, baseline, ncfg):
    """Map a raw count to 0-10 against its own baseline windows.

    Anchors (from config): 0 -> 0, median -> median_score, p90 -> p90_score,
    median + top_multiplier * (p90 - median) -> top_score. Linear in between,
    clamped to 0..top_score.

    Returns None when the baseline is empty: with no history there's nothing to
    compare against, so the caller treats the signal as unavailable.
    """
    if not baseline:
        return None
    s_med, s_p90, s_top = ncfg["median_score"], ncfg["p90_score"], ncfg["top_score"]
    median = percentile(baseline, 50)
    p90 = percentile(baseline, 90)
    # Quiet signals often have p90 == median (e.g. both 0). Without a guard the
    # map would jump straight from median to 10.
    spread = max(p90 - median, float(ncfg["min_spread"]))
    p90 = median + spread
    top = median + ncfg["top_multiplier"] * spread

    value = float(value)
    if value <= 0:
        score = 0.0
    elif value <= median:  # median > 0 here, since value > 0
        score = s_med * value / median
    elif value <= p90:
        score = s_med + (s_p90 - s_med) * (value - median) / (p90 - median)
    elif value < top:
        score = s_p90 + (s_top - s_p90) * (value - p90) / (top - p90)
    else:
        score = s_top
    return max(0.0, min(s_top, score))


def acsc_score(items, acfg):
    """Fixed rule for ASD's ACSC: points per item up to a cap; CRITICAL ALERT -> 10 + floor.

    Returns (signal score, critical flag).
    """
    prefix = acfg["critical_prefix"].upper()
    critical = any(it.title.strip().upper().startswith(prefix) for it in items)
    if critical:
        return float(acfg["critical_signal"]), True
    return float(min(len(items) * acfg["points_per_item"], acfg["cap"])), False


@dataclass
class FinalScore:
    score: float
    band: str
    weights_used: dict
    floor_applied: bool = False
    unavailable: list = field(default_factory=list)


def combine(signal_scores, cfg, acsc_critical=False):
    """Weighted sum with renormalisation, ACSC floor, clamp, round.

    signal_scores: {name: score or None}. None means the source failed.
    """
    weights = cfg["weights"]
    unavailable = [n for n in SIGNALS if signal_scores.get(n) is None]
    optional = set(cfg.get("failures", {}).get("optional", []))
    counted = [n for n in unavailable if n not in optional]
    limit = cfg.get("failures", {}).get("max_unavailable", 1)
    if len(counted) > limit:
        raise TooManyFailures(f"{len(counted)} sources unavailable: {', '.join(counted)}")
    live = [n for n in SIGNALS if n not in unavailable]
    live_total = sum(weights[n] for n in live)
    used = {n: weights[n] / live_total for n in live}
    raw = sum(used[n] * signal_scores[n] for n in live)

    floor_applied = False
    floor = float(cfg["acsc"]["critical_floor"])
    if acsc_critical and "acsc" in live and raw < floor:
        raw = floor
        floor_applied = True

    score = round(max(0.0, min(10.0, raw)), 1)
    label, _, _ = band_for(score)
    return FinalScore(score, label, used, floor_applied, unavailable)
