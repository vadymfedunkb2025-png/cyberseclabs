"""Інтеграційні тести командного інтерфейсу."""

import json
from unittest.mock import Mock

import pytest

from labs.lab04 import api_client, main

from .conftest import CVE_ID, SAMPLE_PATH


def test_local_run_builds_report(monkeypatch, capsys):
    fetch = Mock(side_effect=AssertionError("мережа не повинна викликатися"))
    monkeypatch.setattr(main.api_client, "fetch_response", fetch)
    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    out, err = capsys.readouterr()
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["variant"] == 7
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"
    fetch.assert_not_called()


def test_output_is_not_ascii_escaped(tmp_path, capsys):
    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    data["vulnerabilities"][0]["cve"]["descriptions"][0]["value"] = "Тест ✓"
    path = tmp_path / "ua.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert "Тест ✓" in capsys.readouterr().out


def test_online_mode_uses_client(monkeypatch, capsys):
    fetch = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(main.api_client, "fetch_response", fetch)
    assert main.main(["--cve", "CVE-2021-44228"]) == 0
    fetch.assert_called_once_with("CVE-2021-44228")
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_api_error_exit_code_1(monkeypatch, capsys):
    error = api_client.ApiError("NVD повернув HTTP-помилку 503")
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE_ID]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "503" in err
    assert "Traceback" not in err


def test_missing_file(tmp_path, capsys):
    code = main.main(["--cve", CVE_ID, "--input", str(tmp_path / "none.json")])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "не знайдено" in err


def test_invalid_json_file(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text("{ not json", encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert "некоректний JSON" in capsys.readouterr().err


def test_structure_error_exit_code_1(tmp_path, capsys):
    path = tmp_path / "wrong.json"
    path.write_text('{"vulnerabilities": {}}', encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert "некоректні дані" in capsys.readouterr().err


def test_cve_mismatch_exit_code_1(capsys):
    code = main.main(["--cve", "CVE-2099-10002", "--input", str(SAMPLE_PATH)])
    assert code == 1
    assert "не збігається" in capsys.readouterr().err


@pytest.mark.parametrize(
    "cve", ["cve-2099-10001", "CVE-99-1001", "CVE-2099-123", "CVE-2099-10001x"]
)
def test_bad_cve_argument(cve, capsys):
    with pytest.raises(SystemExit) as info:
        main.main(["--cve", cve, "--input", str(SAMPLE_PATH)])
    assert info.value.code == 2
    assert "CVE" in capsys.readouterr().err


def test_cve_is_required():
    with pytest.raises(SystemExit) as info:
        main.main([])
    assert info.value.code == 2


@pytest.mark.parametrize("bad", [0, 16, True, "7"])
def test_bad_variant_number(monkeypatch, capsys, bad):
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad)
    assert main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "VARIANT_NUMBER" in err


def test_other_variant_via_monkeypatch(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 8)
    assert main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "other"
