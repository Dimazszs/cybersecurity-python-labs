"""Тести аналізу даних для варіанта №14 (threshold=6.0, availabilityImpact=LOW)."""

import copy

import pytest

from labs.lab04 import analysis

CVE_ID = "CVE-2099-10001"
VARIANT = 14


@pytest.fixture
def sample_payload():
    """Базова синтетична відповідь NVD для кожного тесту."""
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE_ID,
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {"lang": "en", "value": "Synthetic vulnerability."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
                                    "availabilityImpact": "LOW",
                                    "baseScore": 6.0,
                                },
                            }
                        ]
                    },
                }
            }
        ]
    }


@pytest.mark.parametrize(
    "score, impact, expected",
    [
        (5.9, "LOW", "other"),
        (6.0, "LOW", "review"),
        (8.5, "LOW", "review"),
        (9.8, "HIGH", "other"),
    ],
)
def test_variant_14_threshold_and_impact(sample_payload, score, impact, expected):
    """Перевірити межі порога 6.0 і значення availabilityImpact."""
    data = copy.deepcopy(sample_payload)
    cvss = data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]
    cvss["baseScore"] = score
    cvss["availabilityImpact"] = impact

    record = analysis.extract_record(data, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)
    assert report["decision"] == expected


def test_not_found_and_rejected(sample_payload):
    """Перевірити стани not_found та rejected."""
    empty = {"vulnerabilities": []}
    report_empty = analysis.build_report(
        analysis.extract_record(empty, CVE_ID), CVE_ID, VARIANT
    )
    assert report_empty["decision"] == "not_found"
    assert report_empty["score"] is None

    rejected = copy.deepcopy(sample_payload)
    rejected["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    report_rej = analysis.build_report(
        analysis.extract_record(rejected, CVE_ID), CVE_ID, VARIANT
    )
    assert report_rej["decision"] == "rejected"
    assert report_rej["score"] is None


def test_missing_metric_and_missing_field(sample_payload):
    """Відсутня оцінка або поле варіанта дають insufficient_data."""
    no_metrics = copy.deepcopy(sample_payload)
    del no_metrics["vulnerabilities"][0]["cve"]["metrics"]
    report1 = analysis.build_report(
        analysis.extract_record(no_metrics, CVE_ID), CVE_ID, VARIANT
    )
    assert report1["decision"] == "insufficient_data"

    no_field = copy.deepcopy(sample_payload)
    del no_field["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["availabilityImpact"]
    report2 = analysis.build_report(
        analysis.extract_record(no_field, CVE_ID), CVE_ID, VARIANT
    )
    assert report2["decision"] == "insufficient_data"


def test_invalid_score_and_impact_raise_value_error(sample_payload):
    """bool, NaN або недопустиме значення поля викликають ValueError."""
    bad_score = copy.deepcopy(sample_payload)
    bad_score["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "baseScore"
    ] = True
    with pytest.raises(ValueError):
        analysis.extract_record(bad_score, CVE_ID)

    bad_impact = copy.deepcopy(sample_payload)
    bad_impact["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "availabilityImpact"
    ] = "UNKNOWN"
    record = analysis.extract_record(bad_impact, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT)


def test_primary_priority_over_secondary(sample_payload):
    """Primary має пріоритет над Secondary навіть якщо стоїть пізніше."""
    data = copy.deepcopy(sample_payload)
    secondary = {
        "source": "other@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:H",
            "availabilityImpact": "HIGH",
            "baseScore": 2.0,
        },
    }
    primary = data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [secondary, primary]

    record = analysis.extract_record(data, CVE_ID)
    assert record is not None
    assert record["score_source"] == "nvd@nist.gov"
    assert record["score"] == 6.0

    # Без Primary береться перший елемент списку
    data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [secondary]
    record_fallback = analysis.extract_record(data, CVE_ID)
    assert record_fallback is not None
    assert record_fallback["score_source"] == "other@example.com"
    assert record_fallback["score"] == 2.0
