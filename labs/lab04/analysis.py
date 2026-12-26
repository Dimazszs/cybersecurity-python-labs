"""Перевірка відповіді NVD та аналіз за правилом варіанта №14."""

import math
from typing import Any

RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}

ALLOWED_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _check_optional_str(data: dict[str, Any], key: str) -> str | None:
    """Перевірити, що наявне необов'язкове поле є непорожнім рядком."""
    if key not in data:
        return None
    val = data[key]
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Поле {key} має бути непорожнім рядком.")
    return val


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис або None.

    Формат результату: словник із ключами vuln_status, description,
    cvss_version, score, score_source, vector, cvss_data.
    """
    if not isinstance(payload, dict):
        raise ValueError("Відповідь NVD має бути JSON-об'єктом.")  # noqa: TRY004

    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Поле vulnerabilities має бути списком.")  # noqa: TRY004
    if len(vulns) == 0:
        return None
    if len(vulns) > 1:
        raise ValueError("Очікується нуль або один елемент у vulnerabilities.")

    item = vulns[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("Елемент vulnerabilities має містити словник cve.")  # noqa: TRY004

    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError(f"Ідентифікатор cve.id не збігається з {cve_id}.")

    vuln_status = _check_optional_str(cve, "vulnStatus")

    description = None
    if "descriptions" in cve:
        descs = cve["descriptions"]
        if not isinstance(descs, list):
            raise ValueError("Поле descriptions має бути списком.")
        for desc in descs:
            if not isinstance(desc, dict):
                raise ValueError("Елемент descriptions має бути словником.")  # noqa: TRY004
            lang = desc.get("lang")
            value = desc.get("value")
            if not isinstance(lang, str) or not isinstance(value, str):
                raise ValueError("Поля lang і value в descriptions мають бути рядками.")  # noqa: TRY004
            if description is None and lang == "en" and value.strip():
                description = value

    record: dict[str, Any] = {
        "vuln_status": vuln_status,
        "description": description,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return record

    if "metrics" not in cve:
        return record
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле metrics має бути словником.")  # noqa: TRY004

    if "cvssMetricV31" not in metrics:
        return record
    cvss_list = metrics["cvssMetricV31"]
    if not isinstance(cvss_list, list):
        raise ValueError("Поле cvssMetricV31 має бути списком.")  # noqa: TRY004
    if len(cvss_list) == 0:
        return record

    for entry in cvss_list:
        if not isinstance(entry, dict):
            raise ValueError("Елемент cvssMetricV31 має бути словником.")  # noqa: TRY004

    chosen = cvss_list[0]
    for entry in cvss_list:
        if entry.get("type") == "Primary":
            chosen = entry
            break

    cvss_data = chosen.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("Поле cvssData має бути словником.")  # noqa: TRY004

    if "baseScore" not in cvss_data:
        raise ValueError("У cvssData відсутнє поле baseScore.")
    score = cvss_data["baseScore"]
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not (0 <= score <= 10)
    ):
        raise ValueError("baseScore має бути скінченним числом від 0 до 10.")

    version = _check_optional_str(cvss_data, "version")
    if version is not None and version != "3.1":
        raise ValueError("Підтримується лише CVSS версії 3.1.")

    vector = _check_optional_str(cvss_data, "vectorString")
    source = _check_optional_str(chosen, "source")

    record.update(
        {
            "cvss_version": version,
            "score": float(score),
            "score_source": source,
            "vector": vector,
            "cvss_data": cvss_data,
        }
    )
    return record


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Побудувати фінальний JSON-звіт для заданого варіанта."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in RULES
    ):
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15.")

    rule = RULES[variant].copy()
    field = rule["field"]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]

    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report

    if record["vuln_status"] is None or record["score"] is None:
        report["decision"] = "insufficient_data"
        return report

    cvss_data = record["cvss_data"]
    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]

    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    observed = cvss_data[field]
    if observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"Недопустиме значення поля {field}: {observed}")

    report["observed"] = observed
    if record["score"] >= rule["threshold"] and observed == rule["expected"]:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
