import json

import pytest
from fakes import ScriptedLLM, StaticRetriever, result, tool_call
from fastapi.testclient import TestClient

from soc_assistant import api


def _client(llm):
    comp = api.Components(StaticRetriever([result("T1110#overview-1", 0.9)]), llm, {"T1110": "Brute Force"})
    api.app.dependency_overrides[api.get_components] = lambda: comp
    api._calls.clear()
    return TestClient(api.app)


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.delenv("API_TOKEN", raising=False)
    yield
    api.app.dependency_overrides.clear()


def test_health():
    r = _client(ScriptedLLM()).get("/health")
    assert r.json() == {"status": "ok"} and "charset=utf-8" in r.headers["content-type"]


def test_ask():
    r = _client(ScriptedLLM("Force brute [T1110#overview-1]")).post("/ask", json={"question": "brute force ?"})
    assert r.status_code == 200 and r.json()["citations"] == ["T1110#overview-1"]


def test_validation_des_entrees():
    assert _client(ScriptedLLM()).post("/ask", json={"question": "a"}).status_code == 422


def test_jeton_exige(monkeypatch):
    monkeypatch.setenv("API_TOKEN", "secret")
    c = _client(ScriptedLLM("ok [T1110#overview-1]"))
    assert c.post("/ask", json={"question": "brute force ?"}).status_code == 401
    assert c.post("/ask", json={"question": "brute force ?"}, headers={"X-API-Token": "secret"}).status_code == 200


def test_limite_de_debit():
    c = _client(ScriptedLLM(*["ok"] * 30))
    codes = [c.post("/ask", json={"question": "brute force ?"}).status_code for _ in range(api.RATE_LIMIT + 1)]
    assert codes[-1] == 429 and codes[0] == 200


def test_incident():
    report = {"summary": "Force brute detectee sur svc_backup.", "severity": "high",
              "techniques": [{"technique_id": "T1110", "name": "Brute Force", "evidence": []}],
              "recommendations": ["Changer le mot de passe"], "sources": []}
    c = _client(ScriptedLLM(tool_call("analyze_logs"), json.dumps(report)))
    r = c.post("/incident", json={"logs": "2026-12-01T10:00:00Z host=WS01 EventID=4625 user=a"})
    assert r.status_code == 200 and r.json()["report"]["severity"] == "high"
    assert r.json()["steps"][0]["tool"] == "analyze_logs"


def test_llm_trop_lent_message_clair():
    import requests

    class SlowLLM:
        def chat(self, messages, tools=None):
            raise requests.ReadTimeout("trop lent")

    r = _client(SlowLLM()).post("/ask", json={"question": "brute force ?"})
    assert r.status_code == 503 and "trop de temps" in r.json()["detail"]
