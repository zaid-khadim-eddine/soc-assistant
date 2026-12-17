"""API HTTP de l'assistant.

Lancement : uvicorn soc_assistant.api:app --reload    puis ouvrir http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from functools import lru_cache

import requests
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .agent.loop import run_agent
from .agent.report import IncidentReport
from .agent.tools import ToolRegistry
from .config import get_settings
from .rag.answer import Answer, answer_question
from .security.guard import neutralize


class UTF8JSONResponse(JSONResponse):
    # charset explicite : sinon certains clients (Windows PowerShell 5.1) affichent mal les accents
    media_type = "application/json; charset=utf-8"


app = FastAPI(title="Assistant SOC", version="1.0.0", default_response_class=UTF8JSONResponse,
              description="RAG et agent d'investigation sur MITRE ATT&CK")


@app.exception_handler(requests.RequestException)
def llm_unreachable(request: Request, exc: requests.RequestException):
    """Le LLM ne repond pas (arrete, trop lent, mauvais nom de modele) : message clair au lieu d'une 500."""
    detail = {
        "ReadTimeout": "Le LLM met trop de temps a repondre : modele trop gros pour ce PC ou LLM_TIMEOUT trop court.",
        "ConnectionError": "LLM injoignable : verifiez qu'Ollama tourne et que LLM_BASE_URL est correct.",
    }.get(type(exc).__name__, f"Erreur du LLM ({type(exc).__name__}) : verifiez LLM_MODEL et LLM_BASE_URL.")
    return JSONResponse(status_code=503, content={"detail": detail})


class Components:
    """Objets lourds (modele d'embeddings, index, LLM), crees une seule fois."""

    def __init__(self, retriever, llm, known_techniques: dict[str, str]):
        self.retriever, self.llm, self.known_techniques = retriever, llm, known_techniques


@lru_cache(maxsize=1)
def get_components() -> Components:
    from .index.embeddings import SentenceTransformerEmbedder
    from .index.hybrid import BM25Retriever, HybridRetriever
    from .index.store import Retriever
    from .ingest.attack import load_jsonl
    from .ingest.chunking import load_chunks
    from .llm import OpenAICompatibleLLM

    retriever = HybridRetriever(Retriever(SentenceTransformerEmbedder()), BM25Retriever(load_chunks()))
    return Components(retriever, OpenAICompatibleLLM(), {t.id: t.name for t in load_jsonl()})


# --------------------------------------------------------------------- securite de l'API
def check_token(x_api_token: str = Header(default="")) -> None:
    expected = get_settings().api_token
    if expected and x_api_token != expected:
        raise HTTPException(status_code=401, detail="jeton invalide")


_calls: dict[str, deque] = defaultdict(deque)
RATE_LIMIT = 20  # requetes par minute et par client (protege les credits LLM d'une demo publique)


def rate_limit(request: Request) -> None:
    client = request.client.host if request.client else "inconnu"
    now, q = time.time(), _calls[client]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="trop de requetes, reessayez dans une minute")
    q.append(now)


guards = [Depends(check_token), Depends(rate_limit)]


# --------------------------------------------------------------------- routes
class AskRequest(BaseModel):
    question: str = Field(min_length=3, max_length=1000)
    k: int = Field(default=5, ge=1, le=10)


class IncidentRequest(BaseModel):
    logs: str = Field(min_length=1, max_length=200_000)
    context: str = Field(default="", max_length=2000)


class IncidentResponse(BaseModel):
    report: IncidentReport | None
    error: str | None
    steps: list[dict]
    unknown_techniques: list[str]


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/ask", response_model=Answer, dependencies=guards)
def ask(req: AskRequest, comp: Components = Depends(get_components)):
    return answer_question(req.question, comp.retriever, comp.llm, k=req.k)


@app.post("/incident", response_model=IncidentResponse, dependencies=guards)
def incident(req: IncidentRequest, comp: Components = Depends(get_components)):
    tools = ToolRegistry(comp.retriever, logs_text=req.logs)
    task = "Investigue l'incident a partir des logs fournis et produis le rapport."
    if req.context:
        task += f"\nContexte donne par l'analyste : {neutralize(req.context)[0]}"
    res = run_agent(task, comp.llm, tools, known_techniques=comp.known_techniques)
    return IncidentResponse(report=res.report, error=res.error, unknown_techniques=res.unknown_techniques,
                            steps=[{"tool": s.tool, "arguments": s.arguments, "ok": s.ok} for s in res.steps])
