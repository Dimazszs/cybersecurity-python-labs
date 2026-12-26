"""Клієнт для запитів до NVD CVE API 2.0."""

import os

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)


class ApiClientError(Exception):
    """Помилка мережі, HTTP-статусу або формату JSON."""


def build_headers() -> dict[str, str]:
    """Сформувати заголовки запиту, додавши apiKey за наявності."""
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> dict:
    """Виконати один GET-запит до NVD API для вказаного CVE."""
    headers = build_headers()
    try:
        response = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
    except requests.exceptions.Timeout as err:
        raise ApiClientError("Перевищено час очікування відповіді NVD API.") from err
    except requests.exceptions.ConnectionError as err:
        raise ApiClientError("Не вдалося з'єднатися з NVD API.") from err
    except requests.exceptions.RequestException as err:
        raise ApiClientError("Помилка мережевого запиту до NVD API.") from err

    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        raise ApiClientError(
            f"Помилка HTTP від NVD API: статус {response.status_code}."
        ) from err

    if response.status_code != 200:
        raise ApiClientError(f"Неочікуваний статус відповіді: {response.status_code}.")

    try:
        return response.json()
    except (requests.exceptions.JSONDecodeError, ValueError) as err:
        raise ApiClientError("Отримано некоректний JSON від NVD API.") from err
