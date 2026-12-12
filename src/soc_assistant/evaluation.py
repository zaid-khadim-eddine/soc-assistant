"""Evaluation chiffree.

    python -m soc_assistant.evaluation retrieval          # compare vecteur / BM25 / hybride (sans LLM)
    python -m soc_assistant.evaluation answers            # refus et citations (avec LLM)

Jeu de questions : eval/questions.jsonl
  {"question": "...", "expected": ["T1003.001"]}   -> question dans le corpus
  {"question": "...", "expected": []}              -> hors corpus : l'assistant doit refuser
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

QUESTIONS = Path("eval/questions.jsonl")
RESULTS = Path("eval/results")


def load_questions(path: Path = QUESTIONS) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _match(found: str, expected: list[str]) -> bool:
    # une sous-technique de la technique attendue compte comme correcte (T1110.001 pour T1110)
    return any(found == e or found.startswith(e + ".") for e in expected)


def retrieval_metrics(results_by_question: list[tuple[list[str], list[str]]], k: int = 5) -> dict:
    """results_by_question : [(identifiants de techniques renvoyes dans l'ordre, attendus)]."""
    hits, rr = 0, 0.0
    for found, expected in results_by_question:
        rank = next((i for i, f in enumerate(found[:k], start=1) if _match(f, expected)), None)
        if rank:
            hits += 1
            rr += 1 / rank
    n = max(len(results_by_question), 1)
    return {f"hit@{k}": round(hits / n, 3), "mrr": round(rr / n, 3), "n": len(results_by_question)}


def refusal_rate(top_scores: list[float], min_score: float) -> float:
    return round(sum(s < min_score for s in top_scores) / max(len(top_scores), 1), 3)


def eval_retrieval(k: int = 5) -> dict:
    from .config import get_settings
    from .index.embeddings import SentenceTransformerEmbedder
    from .index.hybrid import BM25Retriever, HybridRetriever
    from .index.store import Retriever
    from .ingest.chunking import load_chunks

    qs = load_questions()
    in_corpus = [q for q in qs if q["expected"]]
    out_corpus = [q for q in qs if not q["expected"]]
    vector = Retriever(SentenceTransformerEmbedder())
    bm25 = BM25Retriever(load_chunks())
    systems = {"vecteur": vector, "bm25": bm25, "hybride": HybridRetriever(vector, bm25)}
    min_score = get_settings().min_score
    report = {}
    for name, r in systems.items():
        pairs = [([x.technique_id for x in r.search(q["question"], k)], q["expected"]) for q in in_corpus]
        report[name] = retrieval_metrics(pairs, k)
    # refus sans LLM : meilleur score cosinus sous le seuil
    top_in = [max((x.score for x in vector.search(q["question"], 1)), default=0) for q in in_corpus]
    top_out = [max((x.score for x in vector.search(q["question"], 1)), default=0) for q in out_corpus]
    report["seuil_refus"] = {"min_score": min_score,
                             "refus_corrects_hors_corpus": refusal_rate(top_out, min_score),
                             "refus_a_tort_dans_corpus": refusal_rate(top_in, min_score)}
    return report


def eval_answers() -> dict:
    from .api import get_components
    from .rag.answer import answer_question

    comp = get_components()
    qs = load_questions()
    rows = [(q, answer_question(q["question"], comp.retriever, comp.llm)) for q in qs]
    out = [a for q, a in rows if not q["expected"]]
    inn = [(q, a) for q, a in rows if q["expected"]]
    cited = [a for _, a in inn if not a.refused]
    return {
        "refus_corrects_hors_corpus": round(sum(a.refused for a in out) / max(len(out), 1), 3),
        "refus_a_tort_dans_corpus": round(sum(a.refused for _, a in inn) / max(len(inn), 1), 3),
        "reponses_avec_citation": round(sum(bool(a.citations) for a in cited) / max(len(cited), 1), 3),
        "reponses_avec_citation_inventee": round(sum(bool(a.invalid_citations) for a in cited) / max(len(cited), 1), 3),
        "technique_attendue_citee": round(sum(any(_match(c.split("#")[0], q["expected"]) for c in a.citations)
                                              for q, a in inn if not a.refused) / max(len(cited), 1), 3),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["retrieval", "answers"])
    ap.add_argument("-k", type=int, default=5)
    args = ap.parse_args()
    res = eval_retrieval(args.k) if args.what == "retrieval" else eval_answers()
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"{args.what}.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
