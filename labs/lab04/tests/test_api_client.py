"""Тести HTTP-клієнта з підміною requests.get."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def make_response(payload=None, status=200):
    response = Mock(spec=requests.Response)
    response.status_code = status
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    return response


def test_fetch_uses_expected_request(monkeypatch):
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = make_response(payload)
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        URL,
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   "])
def test_headers_blank_key_ignored(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key-123",
    }


def test_fake_key_sent_in_header_not_url(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    fake_get = Mock(return_value=make_response({"vulnerabilities": []}))
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    api_client.fetch_response("CVE-2099-10001")
    kwargs = fake_get.call_args.kwargs
    assert kwargs["headers"]["apiKey"] == "fake-key-123"
    assert kwargs["params"] == {"cveId": "CVE-2099-10001"}


@pytest.mark.parametrize(
    "error, text",
    [
        (requests.exceptions.ConnectTimeout(), "час очікування"),
        (requests.exceptions.ReadTimeout(), "час очікування"),
        (requests.exceptions.ConnectionError(), "з'єднатися"),
    ],
    ids=["connect-timeout", "read-timeout", "connection-error"],
)
def test_network_errors(monkeypatch, error, text):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error))
    with pytest.raises(api_client.ApiError, match=text):
        api_client.fetch_response("CVE-2099-10001")


@pytest.mark.parametrize("status", [404, 403, 500, 503])
def test_http_error(monkeypatch, status):
    response = make_response(status=status)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        f"{status} Error", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiError, match=str(status)) as info:
        api_client.fetch_response("CVE-2099-10001")
    response.json.assert_not_called()
    assert "Error" not in str(info.value)


@pytest.mark.parametrize("status", [204, 301])
def test_unexpected_status(monkeypatch, status):
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=make_response(status=status))
    )
    with pytest.raises(api_client.ApiError, match=str(status)):
        api_client.fetch_response("CVE-2099-10001")


def test_invalid_json(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiError, match="JSON"):
        api_client.fetch_response("CVE-2099-10001")


def test_real_network_is_blocked():
    with pytest.raises(AttributeError):
        requests.get(URL, timeout=1)
