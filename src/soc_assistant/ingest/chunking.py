"""Decoupage des techniques ATT&CK en morceaux (chunks) prets a etre indexes.

Usage :
    python -m soc_assistant.ingest.chunking

Entree : data/processed/techniques.jsonl   Sortie : data/processed/chunks.jsonl

Chaque technique donne jusqu'a trois types de morceaux :
- "overview"    : nom, tactiques, plateformes et description (decoupee si trop longue)
- "detection"   : strategies de detection, analytiques et sources de logs
- "mitigations" : mesures de protection
Chaque morceau commence par un en-tete (identifiant + nom + type) pour garder le contexte,
et porte des metadonnees qui permettront de citer la source.
"""
from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel

from .attack import OUT_PATH as TECHNIQUES_PATH
from .attack import load_jsonl
from .models import Technique

CHUNKS_PATH = Path("data/processed/chunks.jsonl")
MAX_WORDS = 180  # marge sous la limite d'un petit modele d'embeddings (~256 tokens)


class Chunk(BaseModel):
    id: str               # ex. "T1003.001#detection-1"
    technique_id: str     # ex. "T1003.001"
    technique_name: str
    kind: str             # "overview" | "detection" | "mitigations"
    text: str             # texte indexe (en-tete compris)
    url: str
    tactics: list[str]
    platforms: list[str]


# --------------------------------------------------------------------- decoupage du texte
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def split_text(text: str, max_words: int = MAX_WORDS) -> list[str]:
    """Decoupe un texte en blocs de max_words mots au plus.

    On respecte d'abord les paragraphes, puis les phrases ; une phrase trop longue
    est coupee mot a mot en dernier recours. Aucun bloc n'est vide.
    """
    # 1. unites : paragraphes, eux-memes decoupes en phrases s'ils sont trop longs
    units: list[str] = []
    for para in (p.strip() for p in text.split("\n\n")):
        if not para:
            continue
        if len(para.split()) <= max_words:
            units.append(para)
            continue
        for sent in (s.strip() for s in _SENTENCE_END.split(para)):
            words = sent.split()
            for i in range(0, len(words), max_words):   # phrase geante : coupe brute
                if words[i:i + max_words]:
                    units.append(" ".join(words[i:i + max_words]))

    # 2. regroupement glouton des unites tant que la limite n'est pas depassee
    blocks: list[str] = []
    current: list[str] = []
    n = 0
    for unit in units:
        k = len(unit.split())
        if current and n + k > max_words:
            blocks.append("\n\n".join(current))
            current, n = [], 0
        current.append(unit)
        n += k
    if current:
        blocks.append("\n\n".join(current))
    return blocks


# --------------------------------------------------------------------- texte de chaque type
def _header(t: Technique, kind_label: str) -> str:
    return f"{t.id} {t.name} - {kind_label}"


def _detection_text(t: Technique) -> str:
    lines = []
    for det in t.detection:
        lines.append(f"Detection strategy {det.id}: {det.name}.")
        for an in det.analytics:
            logs = "; ".join(f"{s.name} {s.channel}".strip() for s in an.log_sources)
            platforms = ", ".join(an.platforms)
            line = f"Analytic {an.id} ({platforms}): {an.description}"
            if logs:
                line += f" Log sources: {logs}."
            lines.append(line)
    return "\n\n".join(lines)


def _mitigations_text(t: Technique) -> str:
    return "\n\n".join(f"Mitigation {m.id} {m.name}: {m.description}" for m in t.mitigations)


def chunk_technique(t: Technique, max_words: int = MAX_WORDS) -> list[Chunk]:
    tactics = ", ".join(t.tactics)
    platforms = ", ".join(t.platforms)
    sections = [
        ("overview", "Overview",
         f"Tactics: {tactics}. Platforms: {platforms}.\n\n{t.description}"),
        ("detection", "Detection", _detection_text(t)),
        ("mitigations", "Mitigations", _mitigations_text(t)),
    ]
    chunks = []
    for kind, label, body in sections:
        if not body.strip():
            continue                       # pas de detection / mitigation : pas de morceau vide
        header = _header(t, label)
        # l'en-tete compte dans la limite : on reserve sa place
        budget = max(20, max_words - len(header.split()))
        for i, block in enumerate(split_text(body, budget), start=1):
            chunks.append(Chunk(
                id=f"{t.id}#{kind}-{i}",
                technique_id=t.id,
                technique_name=t.name,
                kind=kind,
                text=f"{header}\n\n{block}",
                url=t.url,
                tactics=t.tactics,
                platforms=t.platforms,
            ))
    return chunks


def chunk_all(techniques: list[Technique], max_words: int = MAX_WORDS) -> list[Chunk]:
    return [c for t in techniques for c in chunk_technique(t, max_words)]


def save_chunks(chunks: list[Chunk], path: Path = CHUNKS_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for c in chunks:
            f.write(c.model_dump_json() + "\n")


def load_chunks(path: Path = CHUNKS_PATH) -> list[Chunk]:
    with open(path, encoding="utf-8") as f:
        return [Chunk.model_validate_json(line) for line in f if line.strip()]


def main() -> None:
    techniques = load_jsonl(TECHNIQUES_PATH)
    chunks = chunk_all(techniques)
    save_chunks(chunks)
    by_kind: dict[str, int] = {}
    for c in chunks:
        by_kind[c.kind] = by_kind.get(c.kind, 0) + 1
    sizes = sorted(len(c.text.split()) for c in chunks)
    print(f"{len(techniques)} techniques -> {len(chunks)} morceaux")
    print("par type : " + ", ".join(f"{k} {v}" for k, v in sorted(by_kind.items())))
    print(f"taille en mots : mediane {sizes[len(sizes) // 2]}, max {sizes[-1]} (limite {MAX_WORDS})")
    print(f"-> {CHUNKS_PATH}")


if __name__ == "__main__":
    main()
