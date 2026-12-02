"""Перевірка відповіді NVD і правило аналізу за варіантом."""

import math
from typing import Any

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

# Варіант: (поріг T, поле cvssData, очікуване значення)
RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

_MISSING = object()


def _optional_str(container: dict, key: str, where: str) -> str | None:
    """Відсутнє поле -> None; наявне має бути непорожнім рядком."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _pick_description(cve: dict) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("cve.descriptions має бути списком")
    chosen = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("descriptions: lang і value мають бути рядками")
        if chosen is None and lang == "en" and value.strip():
            chosen = value
    return chosen


def _pick_metric(cve: dict) -> dict | None:
    """Вибрати оцінку CVSS v3.1: перша Primary, інакше перша в списку."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("cve.metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("metrics.cvssMetricV31 має бути списком")
    if not items:
        return None
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("елемент cvssMetricV31 має бути об'єктом")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _check_metric(metric: dict) -> dict[str, Any]:
    """Перевірити вибрану оцінку та повернути її поля для звіту."""
    data = metric.get("cvssData", _MISSING)
    if not isinstance(data, dict):
        raise ValueError("cvssData має бути об'єктом")
    score = data.get("baseScore", _MISSING)
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    version = _optional_str(data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version має дорівнювати '3.1'")
    return {
        "score": float(score),
        "version": version,
        "vector": _optional_str(data, "vectorString", "cvssData"),
        "source": _optional_str(metric, "source", "cvssMetricV31"),
        "cvss_data": dict(data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис або None.

    Формат запису:
        {"cve_id": str, "status": str | None, "description": str | None,
         "metric": None | {"score": float, "version": str | None,
                           "vector": str | None, "source": str | None,
                           "cvss_data": dict}}
    metric = None означає, що оцінки CVSS v3.1 немає (або статус Rejected
    чи відсутній — тоді оцінки не аналізуються). Порушення контракту
    піднімає ValueError. payload не змінюється.
    """
    if not isinstance(payload, dict):
        raise ValueError("відповідь має бути JSON-об'єктом")
    vulns = payload.get("vulnerabilities", _MISSING)
    if not isinstance(vulns, list):
        raise ValueError("vulnerabilities має бути списком")
    if len(vulns) > 1:
        raise ValueError("для одного cveId очікується не більше одного запису")
    if not vulns:
        return None
    item = vulns[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_str(cve, "vulnStatus", "cve")
    record: dict[str, Any] = {
        "cve_id": cve_id,
        "status": status,
        "description": _pick_description(cve),
        "metric": None,
    }
    if status is None or status == "Rejected":
        return record
    metric = _pick_metric(cve)
    if metric is not None:
        record["metric"] = _check_metric(metric)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта до запису й повернути словник звіту."""
    if isinstance(variant, bool) or variant not in RULES:
        raise ValueError("номер варіанта має бути цілим числом від 1 до 15")
    threshold, field, expected = RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["status"]
    if record["status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    metric = record["metric"]
    if record["status"] is None or metric is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = metric["version"]
    report["score"] = metric["score"]
    report["score_source"] = metric["source"]
    report["vector"] = metric["vector"]

    data = metric["cvss_data"]
    if field not in data:
        report["decision"] = "insufficient_data"
        return report
    observed = data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"недопустиме значення cvssData.{field}")
    report["observed"] = observed

    matches = metric["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
