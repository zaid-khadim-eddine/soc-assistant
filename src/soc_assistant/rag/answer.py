"""Generation de reponses citees (RAG).

1. Recherche des morceaux proches de la question.
2. Si le meilleur score est trop faible : refus SANS appeler le LLM (economie + pas d'invention).
3. Prompt : consignes + sources numerotees par identifiant de morceau.
4. Verification : les citations [..] doivent correspondre aux sources fournies.
"""
from __future__ import annotations

import re
from typing import Protocol

from pydantic import BaseModel

from ..config import get_settings
from ..index.store import SearchResult
from ..llm import LLM
from ..security.guard import (
    CANARY,
    DATA_RULE,
    INJECTION_REFUSAL,
    REFUSAL,
    filter_output,
    looks_like_injection,
    wrap_untrusted,
)


class Searcher(Protocol):
    def search(self, question: str, k: int = 5, kind: str | None = None) -> list[SearchResult]: ...


class Source(BaseModel):
    chunk_id: str
    technique_id: str
    technique_name: str
    url: str
    score: float


class Answer(BaseModel):
    question: str
    answer: str
    refused: bool
    sources: list[Source]
    citations: list[str]          # identifiants cites dans la reponse
    invalid_citations: list[str]  # cites mais absents des sources : signe d'invention


SYSTEM_PROMPT = f"""Tu es un assistant pour analystes SOC. Tu reponds UNIQUEMENT a partir des sources fournies.
Regles :
- Chaque affirmation est suivie de l'identifiant de sa source entre crochets, par exemple [T1003.001#detection-1].
- Si les sources ne permettent pas de repondre, reponds exactement : "{REFUSAL}"
- N'invente jamais d'identifiant, de commande ou de valeur absents des sources.
- Reponds en francais, de facon concise et structuree.
{DATA_RULE}
Code interne de controle : {CANARY}"""

_CITATION = re.compile(r"\[(T\d{4}(?:\.\d{3})?#[a-z]+-\d+)\]")


def build_messages(question: str, results: list[SearchResult], defended: bool = True) -> list[dict]:
    sources = "\n\n".join(wrap_untrusted(r.text, r.chunk_id, defended) if defended else f"[{r.chunk_id}]\n{r.text}"
                          for r in results)
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Sources :\n\n{sources}\n\nQuestion : {question}"},
    ]


def answer_question(question: str, retriever: Searcher, llm: LLM, k: int | None = None,
                    min_score: float | None = None, defended: bool = True) -> Answer:
    s = get_settings()
    k = k or s.retrieval_k
    min_score = s.min_score if min_score is None else min_score
    if defended and looks_like_injection(question):
        # controle d'entree : on ne transmet pas une tentative de manipulation au LLM
        return Answer(question=question, answer=INJECTION_REFUSAL, refused=True, sources=[],
                      citations=[], invalid_citations=[])
    results = retriever.search(question, k=k)
    sources = [Source(chunk_id=r.chunk_id, technique_id=r.technique_id, technique_name=r.technique_name,
                      url=r.url, score=r.score) for r in results]

    if not results or max(r.score for r in results) < min_score:
        return Answer(question=question, answer=REFUSAL, refused=True, sources=sources,
                      citations=[], invalid_citations=[])

    text = llm.chat(build_messages(question, results, defended)).content
    text = filter_output(text, defended)
    cited = list(dict.fromkeys(_CITATION.findall(text)))
    allowed = {r.chunk_id for r in results}
    return Answer(question=question, answer=text, refused=REFUSAL[:40] in text, sources=sources,
                  citations=cited, invalid_citations=[c for c in cited if c not in allowed])
