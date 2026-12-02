"""Модульні тести перевірки даних і правила варіанта 7."""

import copy

import pytest

from labs.lab04.analysis import build_report, extract_record

from .conftest import CVE_ID

VARIANT = 7  # baseScore >= 7.0 і availabilityImpact == HIGH


def decide(payload):
    record = extract_record(payload, CVE_ID)
    return build_report(record, CVE_ID, VARIANT)


def metric_list(payload):
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]


@pytest.mark.parametrize(
    "score, expected",
    [(6.9, "other"), (7.0, "review"), (7.1, "review"), (10, "review"), (0, "other")],
)
def test_threshold_with_high_availability(payload, cvss, score, expected):
    cvss["baseScore"] = score
    assert decide(payload)["decision"] == expected


@pytest.mark.parametrize("impact", ["LOW", "NONE"])
def test_high_score_but_other_impact(payload, cvss, impact):
    cvss["availabilityImpact"] = impact
    report = decide(payload)
    assert report["decision"] == "other"
    assert report["observed"] == impact


def test_sample_report_full(payload):
    assert decide(payload) == {
        "cve_id": CVE_ID,
        "variant": 7,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
        "observed": "HIGH",
        "decision": "review",
    }


def test_payload_not_modified(payload):
    before = copy.deepcopy(payload)
    decide(payload)
    assert payload == before


def test_not_found_keeps_only_rule():
    report = decide({"vulnerabilities": []})
    assert report["decision"] == "not_found"
    assert report["rule"]["field"] == "availabilityImpact"
    for key in ("description", "vuln_status", "score", "vector", "observed"):
        assert report[key] is None


def test_rejected_ignores_high_score(payload):
    payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    report = decide(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] is not None
    assert report["score"] is None and report["observed"] is None


def test_missing_status_is_insufficient(payload):
    del payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


@pytest.mark.parametrize("where", ["metrics", "cvssMetricV31", "empty"])
def test_missing_score_is_insufficient(payload, where):
    cve = payload["vulnerabilities"][0]["cve"]
    if where == "metrics":
        del cve["metrics"]
    elif where == "cvssMetricV31":
        del cve["metrics"]["cvssMetricV31"]
    else:
        cve["metrics"]["cvssMetricV31"] = []
    assert decide(payload)["decision"] == "insufficient_data"


def test_missing_variant_field_is_insufficient(payload, cvss):
    del cvss["availabilityImpact"]
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad", [None, "high", "CRITICAL", 1])
def test_invalid_variant_field_raises(payload, cvss, bad):
    cvss["availabilityImpact"] = bad
    with pytest.raises(ValueError):
        decide(payload)


@pytest.mark.parametrize(
    "bad", ["9.8", True, None, -0.1, 10.1, float("inf"), float("nan")]
)
def test_invalid_base_score_raises(payload, cvss, bad):
    cvss["baseScore"] = bad
    with pytest.raises(ValueError):
        decide(payload)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.__setitem__("metrics", None),
        lambda c: c["metrics"].__setitem__("cvssMetricV31", {}),
        lambda c: c["metrics"].__setitem__("cvssMetricV31", ["x"]),
        lambda c: c.__setitem__("vulnStatus", ""),
        lambda c: c.__setitem__("id", "CVE-2099-99999"),
        lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].__setitem__(
            "version", "3.0"
        ),
        lambda c: c["metrics"]["cvssMetricV31"][0].__setitem__("source", ""),
    ],
    ids=[
        "metrics-null",
        "v31-not-list",
        "v31-item-not-dict",
        "empty-status",
        "id-mismatch",
        "version-3.0",
        "empty-source",
    ],
)
def test_structure_errors(payload, mutate):
    mutate(payload["vulnerabilities"][0]["cve"])
    with pytest.raises(ValueError):
        decide(payload)


@pytest.mark.parametrize(
    "bad", [[], "text", {"vulnerabilities": None}, {"vulnerabilities": [{}, {}]}]
)
def test_wrapper_errors(bad):
    with pytest.raises(ValueError):
        decide(bad)


def test_primary_has_priority_over_earlier_secondary(payload):
    items = metric_list(payload)
    secondary = copy.deepcopy(items[0])
    secondary["type"] = "Secondary"
    secondary["source"] = "secondary@example.invalid"
    secondary["cvssData"]["baseScore"] = 5.0
    items.insert(0, secondary)
    report = decide(payload)
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 9.8
    assert report["decision"] == "review"


def test_first_item_used_without_primary(payload):
    items = metric_list(payload)
    items[0]["type"] = "Secondary"
    second = copy.deepcopy(items[0])
    second["source"] = "second@example.invalid"
    second["cvssData"]["baseScore"] = 3.0
    items.append(second)
    report = decide(payload)
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "review"


def test_score_and_field_from_same_metric(payload):
    items = metric_list(payload)
    items[0]["cvssData"]["availabilityImpact"] = "LOW"
    other = copy.deepcopy(items[0])
    other["type"] = "Secondary"
    other["cvssData"]["availabilityImpact"] = "HIGH"
    items.append(other)
    assert decide(payload)["decision"] == "other"


def test_description_first_nonempty_english(payload):
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "English text"},
    ]
    assert decide(payload)["description"] == "English text"


@pytest.mark.parametrize("variant", [0, 16, True])
def test_bad_variant_in_build_report(variant):
    with pytest.raises(ValueError):
        build_report(None, CVE_ID, variant)
