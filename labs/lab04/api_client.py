"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

import os
from typing import Any

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)
API_KEY_ENV = "NVD_API_KEY"


class ApiError(Exception):
    """Помилка отримання відповіді від NVD (мережа, HTTP, JSON)."""


def build_headers() -> dict[str, str]:
    """Повернути заголовки запиту; apiKey додається лише за непорожнього ключа.

    Ключ читається з NVD_API_KEY під час виклику, а не під час імпорту.
    """
    headers = {"Accept": "application/json"}
    key = os.getenv(API_KEY_ENV)
    if key is not None and key.strip():
        headers["apiKey"] = key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконати один GET-запит до NVD і повернути декодований JSON.

    Перенаправлення вимкнені, TLS перевіряється, таймаут (3.05, 10).
    Семантичну перевірку даних виконує analysis.extract_record().
    Піднімає ApiError з коротким повідомленням без ключа, заголовків і тіла.
    """
    try:
        response = requests.get(
            NVD_URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=TIMEOUT,
            allow_redirects=False,
        )
    except requests.exceptions.Timeout:
        raise ApiError("перевищено час очікування відповіді NVD") from None
    except requests.exceptions.ConnectionError:
        raise ApiError("не вдалося з'єднатися з NVD") from None
    except requests.exceptions.RequestException:
        raise ApiError("помилка виконання HTTP-запиту") from None

    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError:
        raise ApiError(f"NVD повернув HTTP-помилку {response.status_code}") from None

    if response.status_code != 200:
        raise ApiError(f"неочікуваний HTTP-статус {response.status_code}")

    try:
        return response.json()
    except requests.exceptions.JSONDecodeError:
        raise ApiError("відповідь NVD не є коректним JSON") from None
