from soc_assistant.llm import OpenAICompatibleLLM


class _Resp:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


def test_requete_et_lecture_des_appels_d_outils(monkeypatch):
    sent = {}

    def fake_post(url, json, timeout, headers):
        sent.update(url=url, payload=json, headers=headers)
        return _Resp({"choices": [{"message": {
            "content": "<think>raisonnement</think>Je lance l'analyse.",
            "tool_calls": [{"id": "c1", "function": {"name": "cve_lookup", "arguments": '{"keyword": "nginx"}'}}],
        }}]})

    monkeypatch.setattr("soc_assistant.llm.requests.post", fake_post)
    llm = OpenAICompatibleLLM(base_url="http://localhost:11434/v1/", model="qwen3", api_key="k")
    r = llm.chat([{"role": "user", "content": "hi"}], tools=[{"type": "function"}])
    assert sent["url"] == "http://localhost:11434/v1/chat/completions"
    assert sent["payload"]["model"] == "qwen3" and sent["payload"]["tools"]
    assert sent["headers"]["Authorization"] == "Bearer k"
    assert r.content == "Je lance l'analyse."                       # raisonnement <think> retire
    assert r.tool_calls[0].name == "cve_lookup" and r.tool_calls[0].arguments == {"keyword": "nginx"}


def test_mode_rapide_qwen3(monkeypatch):
    sent = {}

    def fake_post(url, json, timeout, headers):
        sent.update(payload=json, timeout=timeout)
        return _Resp({"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr("soc_assistant.llm.requests.post", fake_post)
    msgs = [{"role": "system", "content": "consignes"}, {"role": "user", "content": "q"}]
    OpenAICompatibleLLM(model="qwen3:1.7b", no_think=True, timeout=42).chat(msgs)
    assert sent["payload"]["messages"][0]["content"].endswith("/no_think") and sent["timeout"] == 42
    assert msgs[0]["content"] == "consignes"                       # messages d'origine non modifies
    OpenAICompatibleLLM(model="llama3", no_think=True).chat(msgs)
    assert sent["payload"]["messages"][0]["content"] == "consignes"
