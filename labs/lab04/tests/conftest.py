"""Спільні фікстури: ізоляція від мережі та синтетична відповідь NVD."""

import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
SAMPLE = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
CVE_ID = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def payload():
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    return copy.deepcopy(SAMPLE)


@pytest.fixture
def cvss(payload):
    """Посилання на cvssData першої оцінки в копії відповіді."""
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
