"""Tests sur le vrai fichier ATT&CK. Lancez d'abord : python -m soc_assistant.ingest.attack"""
import pytest

from soc_assistant.ingest.attack import OUT_PATH, load_jsonl

pytestmark = [
    pytest.mark.real,
    pytest.mark.skipif(not OUT_PATH.exists(), reason="lancez d'abord l'ingestion"),
]


@pytest.fixture(scope="module")
def techniques():
    return {t.id: t for t in load_jsonl()}


def test_volume_coherent(techniques):
    assert len(techniques) > 500
    assert sum(t.is_subtechnique for t in techniques.values()) > 300


def test_lsass(techniques):
    t = techniques["T1003.001"]
    assert t.name == "LSASS Memory"
    assert "Credential Access" in t.tactics
    assert t.detection and t.detection[0].analytics
    assert t.mitigations


def test_toutes_les_sous_techniques_ont_leur_parent(techniques):
    for t in techniques.values():
        if t.is_subtechnique:
            assert t.parent_id in techniques, t.id


def test_descriptions_propres(techniques):
    for t in techniques.values():
        assert t.description and "(Citation:" not in t.description, t.id
