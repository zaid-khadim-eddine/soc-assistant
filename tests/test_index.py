"""Tests de l'index avec un faux modele d'embeddings : rapides, sans telechargement."""
import hashlib
import re

import numpy as np
import pytest

from soc_assistant.index.store import Retriever, build_index
from soc_assistant.ingest.chunking import Chunk


class FakeEmbedder:
    """Sac de mots hache : deux textes qui partagent des mots ont des vecteurs proches."""

    name = "fake-bow"

    def encode(self, texts):
        out = np.zeros((len(texts), 256))
        for i, t in enumerate(texts):
            for w in re.findall(r"[a-z0-9]+", t.lower()):
                out[i, int(hashlib.md5(w.encode()).hexdigest(), 16) % 256] += 1
        return out / np.maximum(np.linalg.norm(out, axis=1, keepdims=True), 1e-9)


def _chunk(cid, kind, text):
    tid = cid.split("#")[0]
    return Chunk(id=cid, technique_id=tid, technique_name=f"Name {tid}", kind=kind, text=text,
                 url=f"https://attack.mitre.org/techniques/{tid}", tactics=["Credential Access"],
                 platforms=["Windows"])


CHUNKS = [
    _chunk("T1003.001#overview-1", "overview", "lsass memory credential dumping mimikatz procdump"),
    _chunk("T1003.001#detection-1", "detection", "detect process access to lsass sysmon event 10"),
    _chunk("T1110#overview-1", "overview", "brute force password guessing many failed logons"),
    _chunk("T1059.001#overview-1", "overview", "powershell encoded command execution scripts"),
]


@pytest.fixture
def retriever(tmp_path):
    assert build_index(CHUNKS, FakeEmbedder(), tmp_path) == 4
    return Retriever(FakeEmbedder(), tmp_path)


def test_trouve_le_bon_morceau(retriever):
    assert retriever.search("password guessing failed logons", k=1)[0].technique_id == "T1110"


def test_scores_tries_et_metadonnees(retriever):
    res = retriever.search("lsass credential dumping", k=3)
    assert res[0].chunk_id == "T1003.001#overview-1"
    assert [r.score for r in res] == sorted([r.score for r in res], reverse=True)
    assert res[0].url.endswith("T1003.001") and res[0].text.startswith("lsass")


def test_filtre_par_type(retriever):
    res = retriever.search("lsass", k=4, kind="detection")
    assert [r.kind for r in res] == ["detection"]


def test_reconstruction_sans_doublons(tmp_path):
    build_index(CHUNKS, FakeEmbedder(), tmp_path)
    assert build_index(CHUNKS, FakeEmbedder(), tmp_path) == 4


def test_refuse_un_autre_modele(retriever, tmp_path):
    class Other(FakeEmbedder):
        name = "autre-modele"
    with pytest.raises(ValueError):
        Retriever(Other(), tmp_path)
