"""Faux objets partages par les tests (aucun reseau, aucun modele)."""
from soc_assistant.index.store import SearchResult
from soc_assistant.llm import LLMResponse, ToolCall


def result(cid: str, score: float = 0.8, text: str = "texte") -> SearchResult:
    tid = cid.split("#")[0]
    kind = cid.split("#")[1].split("-")[0]
    return SearchResult(chunk_id=cid, technique_id=tid, technique_name=f"Name {tid}", kind=kind,
                        url=f"https://attack.mitre.org/techniques/{tid}", score=score, text=text)


class StaticRetriever:
    def __init__(self, results):
        self.results = results

    def search(self, question, k=5, kind=None):
        return [r for r in self.results if not kind or r.kind == kind][:k]


class ScriptedLLM:
    """Renvoie une suite de reponses predefinies et garde les messages recus."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def chat(self, messages, tools=None):
        self.calls.append(messages)
        r = self.responses.pop(0) if self.responses else LLMResponse(content="")
        return r if isinstance(r, LLMResponse) else LLMResponse(content=r)


def tool_call(name, **args):
    return LLMResponse(content="", tool_calls=[ToolCall(id=f"call_{name}", name=name, arguments=args)])
