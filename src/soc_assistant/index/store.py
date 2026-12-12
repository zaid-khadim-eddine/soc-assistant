"""Base vectorielle (Chroma) : construction de l'index et recherche.

Usage :
    python -m soc_assistant.index.store build
    python -m soc_assistant.index.store search "how to detect credential dumping" -k 5
"""
from __future__ import annotations

import argparse
from pathlib import Path

from pydantic import BaseModel

from ..ingest.chunking import CHUNKS_PATH, Chunk, load_chunks
from .embeddings import Embedder, SentenceTransformerEmbedder

INDEX_DIR = Path("data/index")
COLLECTION = "attack"
BATCH = 500


class SearchResult(BaseModel):
    chunk_id: str
    technique_id: str
    technique_name: str
    kind: str
    url: str
    score: float       # similarite cosinus : 1 = identique, 0 = sans rapport
    text: str


def _client(path: Path):
    import chromadb
    from chromadb.config import Settings

    path.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False))


def build_index(chunks: list[Chunk], embedder: Embedder, path: Path = INDEX_DIR) -> int:
    """(Re)construit l'index : supprime l'ancienne collection puis ajoute tous les morceaux."""
    client = _client(path)
    if COLLECTION in [c.name for c in client.list_collections()]:
        client.delete_collection(COLLECTION)
    # "cosine" : Chroma renvoie une distance = 1 - similarite cosinus
    col = client.create_collection(COLLECTION, metadata={"hnsw:space": "cosine", "embedder": embedder.name})
    for i in range(0, len(chunks), BATCH):
        batch = chunks[i:i + BATCH]
        col.add(
            ids=[c.id for c in batch],
            embeddings=embedder.encode([c.text for c in batch]).tolist(),
            documents=[c.text for c in batch],
            metadatas=[{
                "technique_id": c.technique_id,
                "technique_name": c.technique_name,
                "kind": c.kind,
                "url": c.url,
                "tactics": ", ".join(c.tactics),       # Chroma n'accepte que des valeurs simples
                "platforms": ", ".join(c.platforms),
            } for c in batch],
        )
    return col.count()


class Retriever:
    """Recherche des morceaux les plus proches d'une question."""

    def __init__(self, embedder: Embedder, path: Path = INDEX_DIR):
        self.embedder = embedder
        self.col = _client(path).get_collection(COLLECTION)
        built_with = (self.col.metadata or {}).get("embedder")
        if built_with and built_with != embedder.name:
            raise ValueError(f"index construit avec {built_with}, pas avec {embedder.name} : reconstruisez-le")

    def search(self, question: str, k: int = 5, kind: str | None = None) -> list[SearchResult]:
        res = self.col.query(
            query_embeddings=self.embedder.encode([question]).tolist(),
            n_results=k,
            where={"kind": kind} if kind else None,
        )
        out = []
        for cid, doc, meta, dist in zip(res["ids"][0], res["documents"][0],
                                        res["metadatas"][0], res["distances"][0], strict=True):
            out.append(SearchResult(
                chunk_id=cid, technique_id=meta["technique_id"], technique_name=meta["technique_name"],
                kind=meta["kind"], url=meta["url"], score=round(1 - dist, 4), text=doc,
            ))
        return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Index vectoriel ATT&CK")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build", help="construire l'index a partir de chunks.jsonl")
    s = sub.add_parser("search", help="chercher les morceaux proches d'une question")
    s.add_argument("question")
    s.add_argument("-k", type=int, default=5)
    s.add_argument("--kind", choices=["overview", "detection", "mitigations"])
    args = ap.parse_args()

    embedder = SentenceTransformerEmbedder()
    if args.cmd == "build":
        n = build_index(load_chunks(CHUNKS_PATH), embedder)
        print(f"{n} morceaux indexes avec {embedder.name} -> {INDEX_DIR}")
    else:
        for r in Retriever(embedder).search(args.question, args.k, args.kind):
            print(f"{r.score:.3f}  {r.chunk_id:<28} {r.technique_name}")


if __name__ == "__main__":
    main()
