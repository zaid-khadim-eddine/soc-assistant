from soc_assistant.ingest.attack import parse_techniques
from soc_assistant.ingest.chunking import chunk_all, chunk_technique, split_text
from soc_assistant.ingest.models import Technique


def _technique(description: str) -> Technique:
    return Technique(id="T9000", name="Test Technique", url="https://attack.mitre.org/techniques/T9000",
                     description=description, tactics=["Execution"], platforms=["Linux"],
                     is_subtechnique=False)


def test_texte_court_un_seul_bloc():
    assert split_text("Une phrase courte.", max_words=50) == ["Une phrase courte."]


def test_respecte_la_limite_et_ne_perd_aucun_mot():
    text = "\n\n".join(" ".join(f"mot{i}_{j}." for j in range(40)) for i in range(10))
    blocks = split_text(text, max_words=50)
    assert all(0 < len(b.split()) <= 50 for b in blocks)
    assert sum(len(b.split()) for b in blocks) == len(text.split())   # rien de perdu


def test_phrase_geante_coupee():
    blocks = split_text(" ".join(["mot"] * 130), max_words=50)
    assert [len(b.split()) for b in blocks] == [50, 50, 30]


def test_types_de_morceaux(mini_bundle):
    t = {x.id: x for x in parse_techniques(mini_bundle)}["T1003.001"]
    kinds = [c.kind for c in chunk_technique(t)]
    assert kinds == ["overview", "detection", "mitigations"]


def test_pas_de_morceau_vide_sans_detection(mini_bundle):
    parent = {x.id: x for x in parse_techniques(mini_bundle)}["T1003"]
    assert [c.kind for c in chunk_technique(parent)] == ["overview"]


def test_en_tete_et_metadonnees(mini_bundle):
    t = {x.id: x for x in parse_techniques(mini_bundle)}["T1003.001"]
    det = [c for c in chunk_technique(t) if c.kind == "detection"][0]
    assert det.text.startswith("T1003.001 LSASS Memory - Detection")
    assert "WinEventLog:Sysmon EventCode=10" in det.text
    assert det.id == "T1003.001#detection-1"
    assert det.url.endswith("T1003.001") and det.tactics == ["Credential Access"]


def test_longue_description_plusieurs_morceaux_avec_en_tete():
    long_desc = " ".join(f"Sentence number {i} is here." for i in range(200))
    chunks = chunk_technique(_technique(long_desc), max_words=100)
    assert len(chunks) > 1
    assert all(c.text.startswith("T9000 Test Technique - Overview") for c in chunks)
    assert all(len(c.text.split()) <= 100 for c in chunks)          # en-tete compris
    assert [c.id for c in chunks] == [f"T9000#overview-{i}" for i in range(1, len(chunks) + 1)]


def test_identifiants_uniques(mini_bundle):
    ids = [c.id for c in chunk_all(parse_techniques(mini_bundle))]
    assert len(ids) == len(set(ids))
