"""Render the daily 'How on fire is the world?' gauge as a PNG.

Usage: python gauge.py 6.8 "Fri 11 Dec 2026" out.png
"""
import math
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import Wedge, Circle

# Register the bundled Inter font (SIL OFL). Ubuntu runners don't ship it.
FONT_DIR = Path(__file__).resolve().parent.parent / "assets" / "fonts"
for _font in sorted(FONT_DIR.glob("*.ttf")):
    font_manager.fontManager.addfont(str(_font))

# Status palette (fill carries severity; label always printed beside it)
BANDS = [
    # (upper bound, label, fill, track)
    (3.0, "Calm", "#0aac23", "#d6f1da"),
    (5.0, "Smouldering", "#fbb315", "#fef0cf"),
    (7.0, "Running hot", "#f18a59", "#fce3d6"),
    (9.0, "On fire", "#dc3c3d", "#f8d8d8"),
    (10.01, "Dumpster fire", "#dc3c3d", "#f8d8d8"),
]
TEXT = "#191919"
TEXT_2 = "#666666"
AXIS = "#c2c2c2"
SURFACE = "#ffffff"


def band_for(score):
    for upper, label, fill, track in BANDS:
        if score < upper:
            return label, fill, track
    return BANDS[-1][1:]


def angle(v):
    """0 -> 180 deg (left), 10 -> 0 deg (right)."""
    return 180 - (v / 10) * 180


def render(score, date_label, out_path, footer="CISA KEV · ransomware.live · ASD's ACSC · NVD"):
    score = max(0.0, min(10.0, float(score)))
    label, fill, track = band_for(score)

    plt.rcParams["font.family"] = ["Inter", "DejaVu Sans"]
    fig = plt.figure(figsize=(4, 3.0), dpi=300, facecolor=SURFACE)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(-1.35, 1.35)
    ax.set_ylim(-0.95, 1.55)
    ax.set_aspect("equal")
    ax.axis("off")

    r, w = 1.0, 0.2
    # Track (lighter step of the current band's hue) then the filled arc
    ax.add_patch(Wedge((0, 0), r, 0, 180, width=w, facecolor=track, edgecolor="none"))
    if score > 0:
        ax.add_patch(Wedge((0, 0), r, angle(score), 180, width=w, facecolor=fill, edgecolor="none"))
        # rounded leading end
        a = math.radians(angle(score))
        cx, cy = (r - w / 2) * math.cos(a), (r - w / 2) * math.sin(a)
        ax.add_patch(Circle((cx, cy), w / 2, facecolor=fill, edgecolor="none"))
    # rounded caps on the track's far end and the start
    ax.add_patch(Circle(((r - w / 2), 0), w / 2, facecolor=fill if score >= 10 else track, edgecolor="none"))
    ax.add_patch(Circle((-(r - w / 2), 0), w / 2, facecolor=fill if score > 0 else track, edgecolor="none"))

    # Ticks 0..10, labels at 0, 5, 10
    for v in range(11):
        a = math.radians(angle(v))
        r0, r1 = r + 0.03, r + (0.09 if v % 5 == 0 else 0.06)
        ax.plot([r0 * math.cos(a), r1 * math.cos(a)], [r0 * math.sin(a), r1 * math.sin(a)],
                color=AXIS, lw=0.8, solid_capstyle="round")
        if v % 5 == 0:
            ax.text(1.17 * math.cos(a), 1.17 * math.sin(a) - (0.02 if v != 5 else -0.02), str(v),
                    ha="center", va="center", fontsize=6.5, color=TEXT_2)

    # Hero number and band label
    ax.text(0, 0.22, f"{score:.1f}", ha="center", va="center", fontsize=30,
            fontweight="bold", color=TEXT)
    ax.text(0, -0.13, label, ha="center", va="center", fontsize=10, fontweight="bold", color=TEXT)

    # Title, date, footer
    ax.text(-1.3, 1.45, "How on fire is the world?", ha="left", va="center",
            fontsize=10, fontweight="bold", color=TEXT)
    ax.text(1.3, 1.45, date_label, ha="right", va="center", fontsize=7, color=TEXT_2)
    ax.text(0, -0.42, "Daily cyber threat score, 0 to 10", ha="center", va="center",
            fontsize=6.5, color=TEXT_2)
    ax.plot([-1.3, 1.3], [-0.6, -0.6], color="#e7e7e7", lw=0.6)
    ax.text(0, -0.75, footer, ha="center", va="center", fontsize=5.5, color=TEXT_2)

    fig.savefig(out_path, dpi=300, facecolor=SURFACE)
    plt.close(fig)


if __name__ == "__main__":
    render(float(sys.argv[1]), sys.argv[2], sys.argv[3])
