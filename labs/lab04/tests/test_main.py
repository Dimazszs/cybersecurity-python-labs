"""Тести командного інтерфейсу main.py."""

import json
from pathlib import Path

import pytest

from labs.lab04 import main as cli_main


def test_cli_local_mode_success(capsys):
    """Локальний запуск на синтетичному файлі дає код 0 і decision=other для №14."""
    sample_file = Path("labs/lab04/data/nvd_sample.json")
    code = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(sample_file)])
    assert code == 0

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["cve_id"] == "CVE-2099-10001"
    assert report["variant"] == 14
    assert report["decision"] == "other"
    assert report["observed"] == "HIGH"


def test_cli_missing_file_and_invalid_json(tmp_path, capsys):
    """Відсутній файл і пошкоджений JSON завершуються кодом 1."""
    missing = tmp_path / "nope.json"
    code1 = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(missing)])
    assert code1 == 1
    assert "Помилка" in capsys.readouterr().err

    broken = tmp_path / "broken.json"
    broken.write_text("{not valid json", encoding="utf-8")
    code2 = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(broken)])
    assert code2 == 1
    assert "Помилка" in capsys.readouterr().err


def test_cli_invalid_cve_and_variant(monkeypatch, capsys):
    """Некоректний формат CVE або номер варіанта дають код 2."""
    code = cli_main.main(["--cve", "cve-bad"])
    assert code == 2
    assert "Помилка" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        cli_main.main([])
    assert exc.value.code == 2

    monkeypatch.setattr(cli_main, "VARIANT_NUMBER", 99)
    code_var = cli_main.main(["--cve", "CVE-2099-10001"])
    assert code_var == 2
