"""Tests sur les vrais morceaux. Lancez d'abord l'ingestion puis le chunking."""
import pytest

from soc_assistant.ingest.chunking import CHUNKS_PATH, MAX_WORDS, load_chunks

pytestmark = [
    pytest.mark.real,
    pytest.mark.skipif(not CHUNKS_PATH.exists(), reason="lancez d'abord le chunking"),
]


@pytest.fixture(scope="module")
def chunks():
    return load_chunks()


def test_limite_respectee(chunks):
    assert all(len(c.text.split()) <= MAX_WORDS for c in chunks)


def test_chaque_technique_a_un_overview(chunks):
    techniques = {c.technique_id for c in chunks}
    overviews = {c.technique_id for c in chunks if c.kind == "overview"}
    assert techniques == overviews and len(techniques) > 500


def test_identifiants_uniques(chunks):
    ids = [c.id for c in chunks]
    assert len(ids) == len(set(ids))


def test_lsass_a_ses_trois_types(chunks):
    kinds = {c.kind for c in chunks if c.technique_id == "T1003.001"}
    assert kinds == {"overview", "detection", "mitigations"}
