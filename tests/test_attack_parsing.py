from soc_assistant.ingest.attack import clean_text, load_jsonl, parse_techniques, save_jsonl


def _by_id(techniques):
    return {t.id: t for t in techniques}


def test_exclut_revoquees_et_depreciees(mini_bundle):
    ids = {t.id for t in parse_techniques(mini_bundle)}
    assert ids == {"T1003", "T1003.001"}


def test_champs_de_base(mini_bundle):
    t = _by_id(parse_techniques(mini_bundle))["T1003.001"]
    assert t.name == "LSASS Memory"
    assert t.tactics == ["Credential Access"]          # shortname traduit en nom lisible
    assert t.platforms == ["Windows"]
    assert t.is_subtechnique and t.parent_id == "T1003"
    assert t.url.endswith("T1003.001")


def test_parent_sans_parent_id(mini_bundle):
    t = _by_id(parse_techniques(mini_bundle))["T1003"]
    assert not t.is_subtechnique and t.parent_id is None


def test_nettoyage_description(mini_bundle):
    d = _by_id(parse_techniques(mini_bundle))["T1003.001"].description
    assert "Citation" not in d and "](" not in d and "<code>" not in d
    assert d == "Access LSASS with `procdump`."


def test_detection_strategie_et_analytique(mini_bundle):
    t = _by_id(parse_techniques(mini_bundle))["T1003.001"]
    assert len(t.detection) == 1
    det = t.detection[0]
    assert det.id == "DET0001" and det.name == "Detect LSASS access"
    assert det.analytics[0].id == "AN0001"
    assert det.analytics[0].log_sources[0].name == "WinEventLog:Sysmon"
    assert _by_id(parse_techniques(mini_bundle))["T1003"].detection == []


def test_mitigations_actives_seulement(mini_bundle):
    mits = _by_id(parse_techniques(mini_bundle))["T1003.001"].mitigations
    assert [m.id for m in mits] == ["M1043"]
    assert mits[0].description == "Enable Credential Guard."   # description de la relation


def test_clean_text():
    assert clean_text("a (Citation: X) [b](http://u) <code>c</code>") == "a  b `c`"


def test_aller_retour_jsonl(mini_bundle, tmp_path):
    techniques = parse_techniques(mini_bundle)
    path = tmp_path / "t.jsonl"
    save_jsonl(techniques, path)
    assert load_jsonl(path) == techniques
