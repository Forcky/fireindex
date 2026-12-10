import json
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fireindex.config import load_config  # noqa: E402
from fireindex.sources.common import make_windows  # noqa: E402

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def cfg():
    return load_config()


@pytest.fixture
def run_utc():
    # Thursday 10 Dec 2026, 07:30 in Hobart (AEDT, UTC+11) = 20:30 UTC on the 9th
    return datetime(2026, 12, 10, 7, 30, tzinfo=ZoneInfo("Australia/Hobart")).astimezone(ZoneInfo("UTC"))


@pytest.fixture
def windows(run_utc):
    return make_windows(run_utc, 24, 90)


def load_json(name):
    return json.loads((FIX / name).read_text())


def load_bytes(name):
    return (FIX / name).read_bytes()
