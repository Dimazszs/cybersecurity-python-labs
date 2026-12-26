"""Тести для HTTP-клієнта api_client.py."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client


def test_fetch_uses_expected_request(monkeypatch):
    """Перевірити URL, params, заголовки, таймаут і allow_redirects."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_build_headers_with_and_without_key(monkeypatch):
    """Перевірити формування заголовка apiKey."""
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key",
    }

    monkeypatch.setenv("NVD_API_KEY", "   ")
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_fetch_http_error(monkeypatch):
    """Перевірити обробку HTTP-помилки через raise_for_status."""
    response = Mock(spec=requests.Response)
    response.status_code = 500
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        response=response
    )
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.ApiClientError, match="500"):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_timeout_error(monkeypatch):
    """Перевірити обробку таймауту."""
    fake_get = Mock(side_effect=requests.exceptions.Timeout("timeout"))
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.ApiClientError, match="очікування"):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_invalid_json(monkeypatch):
    """Перевірити обробку некоректного JSON."""
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.ApiClientError, match="JSON"):
        api_client.fetch_response("CVE-2099-10001")
