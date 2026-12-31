"""Tests du projet pilote CERBÈRE."""

from __future__ import annotations

import pytest

from app import handle_get, safe_calc


def test_health_ok():
    code, body = handle_get("/health")
    assert code == 200
    assert body["status"] == "ok"


def test_calc_nominal():
    code, body = handle_get("/calc?expr=2%2B3*4")
    assert code == 200
    assert body["result"] == 14.0


def test_calc_refuse_code_arbitraire():
    with pytest.raises(ValueError):
        safe_calc("__import__('os').system('id')")
