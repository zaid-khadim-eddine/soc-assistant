"""Recherche hybride : BM25 (mots exacts) + vecteurs (sens), fusionnes par RRF.

BM25 est fort sur les identifiants et noms precis (T1003.001, mimikatz, 4625) ;
les embeddings sont forts sur les reformulations. RRF combine les deux classements :
score(d) = somme sur chaque classement de 1 / (k + rang(d)), avec k = 60.
"""
from __future__ import annotations

import re

from rank_bm25 import BM25Okapi

from ..ingest.chunking import Chunk
from .store import Retriever, SearchResult

_TOKEN = re.compile(r"[a-z0-9]+(?:\.[0-9]+)?")


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


class BM25Retriever:
    def __init__(self, chunks: list[Chunk]):
        self.chunks = chunks
        self.bm25 = BM25Okapi([tokenize(c.text) for c in chunks])

    def search(self, question: str, k: int = 5, kind: str | None = None) -> list[SearchResult]:
        scores = self.bm25.get_scores(tokenize(question))
        order = sorted(range(len(self.chunks)), key=lambda i: scores[i], reverse=True)
        out = []
        for i in order:
            c = self.chunks[i]
            if kind and c.kind != kind:
                continue
            if scores[i] <= 0:
                break
            out.append(SearchResult(chunk_id=c.id, technique_id=c.technique_id, technique_name=c.technique_name,
                                    kind=c.kind, url=c.url, score=round(float(scores[i]), 4), text=c.text))
            if len(out) == k:
                break
        return out


def rrf(rankings: list[list[SearchResult]], k: int = 5, c: int = 60) -> list[SearchResult]:
    fused: dict[str, float] = {}
    best: dict[str, SearchResult] = {}
    for ranking in rankings:
        for rank, r in enumerate(ranking, start=1):
            fused[r.chunk_id] = fused.get(r.chunk_id, 0.0) + 1.0 / (c + rank)
            best.setdefault(r.chunk_id, r)
    order = sorted(fused, key=fused.get, reverse=True)[:k]
    # on garde le score cosinus du vecteur quand il existe (utile pour le seuil de refus)
    return [best[cid] for cid in order]


class HybridRetriever:
    def __init__(self, vector: Retriever, bm25: BM25Retriever, depth: int = 30):
        self.vector, self.bm25, self.depth = vector, bm25, depth

    def search(self, question: str, k: int = 5, kind: str | None = None) -> list[SearchResult]:
        v = self.vector.search(question, self.depth, kind)
        b = self.bm25.search(question, self.depth, kind)
        fused = rrf([v, b], k=k)
        vec_scores = {r.chunk_id: r.score for r in v}
        return [r.model_copy(update={"score": vec_scores.get(r.chunk_id, 0.0)}) for r in fused]
