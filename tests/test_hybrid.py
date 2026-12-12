from fakes import StaticRetriever, result

from soc_assistant.index.hybrid import BM25Retriever, HybridRetriever, rrf, tokenize
from soc_assistant.ingest.chunking import Chunk


def _c(cid, text):
    tid = cid.split("#")[0]
    return Chunk(id=cid, technique_id=tid, technique_name=tid, kind="overview", text=text,
                 url="u", tactics=[], platforms=[])


def test_tokenize_garde_les_identifiants():
    assert "t1003.001" in tokenize("See T1003.001 and EventCode=10")


def test_rrf_favorise_les_documents_presents_dans_les_deux_listes():
    a = [result("A#overview-1"), result("B#overview-1"), result("C#overview-1")]
    b = [result("C#overview-1"), result("D#overview-1"), result("A#overview-1")]
    fused = [r.chunk_id for r in rrf([a, b], k=4)]
    assert fused[:2] == ["A#overview-1", "C#overview-1"]


def test_bm25_trouve_un_mot_exact():
    chunks = [_c("T1003.001#overview-1", "mimikatz sekurlsa logonpasswords lsass"),
              _c("T1110#overview-1", "password guessing brute force"),
              _c("T1059.001#overview-1", "powershell encoded command")]
    assert BM25Retriever(chunks).search("mimikatz", 1)[0].technique_id == "T1003.001"


def test_hybride_garde_le_score_vecteur():
    vec = StaticRetriever([result("T1110#overview-1", 0.7), result("T1003.001#overview-1", 0.5)])
    bm = StaticRetriever([result("T1003.001#overview-1", 12.0)])
    out = HybridRetriever(vec, bm).search("q", k=2)
    assert {r.chunk_id: r.score for r in out}["T1003.001#overview-1"] == 0.5
