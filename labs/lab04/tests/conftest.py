"""Спільні фікстури та ізоляція тестів від мережі."""

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Заборонити реальні запити requests і прибрати успадкований ключ."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")
