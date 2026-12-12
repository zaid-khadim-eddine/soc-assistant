"""Recherche sur le vrai index. Lancez d'abord : python -m soc_assistant.index.store build"""
import pytest

from soc_assistant.index.store import INDEX_DIR

pytestmark = [
    pytest.mark.real,
    pytest.mark.skipif(not (INDEX_DIR / "chroma.sqlite3").exists(), reason="construisez d'abord l'index"),
]


@pytest.fixture(scope="module")
def retriever():
    from soc_assistant.index.embeddings import SentenceTransformerEmbedder
    from soc_assistant.index.store import Retriever
    return Retriever(SentenceTransformerEmbedder())


@pytest.mark.parametrize("question, attendu", [
    ("dumping credentials from the memory of the LSASS process", "T1003.001"),
    ("adversary guessing passwords with many failed login attempts", "T1110"),
    ("malicious PowerShell commands and scripts", "T1059.001"),
])
def test_bonne_technique_dans_le_top5(retriever, question, attendu):
    ids = [r.technique_id for r in retriever.search(question, k=5)]
    assert any(i == attendu or i.startswith(attendu + ".") for i in ids), ids
