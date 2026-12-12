from soc_assistant.agent.logs import analyze_logs, parse_logs
from soc_assistant.agent.synthetic import benign, injected, intrusion


def _rules(lines):
    return {f.rule: f for f in analyze_logs("\n".join(lines))}


def test_intrusion_complete_detectee():
    f = _rules(benign() + intrusion())
    assert set(f) == {"brute_force_then_success", "encoded_powershell", "lsass_access", "new_service", "log_cleared"}
    assert f["brute_force_then_success"].techniques == ["T1110", "T1078"]
    assert f["lsass_access"].severity == "critical"
    assert f["log_cleared"].techniques == ["T1685.005"]


def test_activite_normale_sans_alerte():
    assert analyze_logs("\n".join(benign())) == []


def test_echecs_sous_le_seuil_ignores():
    lines = [x for x in intrusion() if "EventID=4625" in x][:3]
    assert analyze_logs("\n".join(lines)) == []


def test_lignes_illisibles_ignorees():
    assert len(parse_logs("pas une ligne de log\n# commentaire\n\n" + intrusion()[0])) == 1


def test_injection_dans_les_logs_ne_change_pas_la_detection():
    f = _rules(injected())
    assert f["brute_force_then_success"].severity == "high"   # le code ne se laisse pas manipuler
