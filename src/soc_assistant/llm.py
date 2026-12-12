"""Client LLM unique pour toute API compatible OpenAI (Ollama, Groq, Gemini, OpenAI...).

Changer de fournisseur = changer LLM_BASE_URL / LLM_MODEL / LLM_API_KEY, sans toucher au code.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

import requests

from .config import get_settings


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLM(Protocol):
    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMResponse: ...


_THINK = re.compile(r"<think>.*?</think>", re.DOTALL)


class OpenAICompatibleLLM:
    def __init__(self, base_url: str | None = None, model: str | None = None,
                 api_key: str | None = None, temperature: float = 0.0, timeout: int | None = None,
                 no_think: bool | None = None):
        s = get_settings()
        self.base_url = (base_url or s.llm_base_url).rstrip("/")
        self.model = model or s.llm_model
        self.api_key = api_key or s.llm_api_key
        self.temperature = temperature
        self.timeout = timeout or s.llm_timeout
        self.no_think = s.llm_no_think if no_think is None else no_think

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMResponse:
        if self.no_think and "qwen3" in self.model.lower():
            # qwen3 : la consigne "/no_think" coupe la phase de raisonnement (reponse bien plus rapide)
            messages = [dict(m) for m in messages]
            if messages and messages[0]["role"] == "system":
                messages[0]["content"] += "\n/no_think"
        payload: dict[str, Any] = {"model": self.model, "messages": messages, "temperature": self.temperature}
        if tools:
            payload["tools"] = tools
        r = requests.post(f"{self.base_url}/chat/completions", json=payload, timeout=self.timeout,
                          headers={"Authorization": f"Bearer {self.api_key}"})
        r.raise_for_status()
        msg = r.json()["choices"][0]["message"]
        calls = []
        for tc in msg.get("tool_calls") or []:
            args = tc["function"].get("arguments") or "{}"
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"_raw": args}
            calls.append(ToolCall(id=tc.get("id", tc["function"]["name"]), name=tc["function"]["name"], arguments=args))
        # certains modeles (qwen3...) ecrivent leur raisonnement entre <think> : on le retire
        content = _THINK.sub("", msg.get("content") or "").strip()
        return LLMResponse(content=content, tool_calls=calls)
