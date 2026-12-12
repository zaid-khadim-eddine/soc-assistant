from fakes import StaticRetriever, result

from soc_assistant.agent.synthetic import intrusion
from soc_assistant.agent.tools import ToolRegistry


def _reg(**kw):
    r = StaticRetriever([result("T1110#overview-1", 0.6), result("T1110#detection-1", 0.5),
                         result("T1078#overview-1", 0.7)])
    return ToolRegistry(r, **kw)


def test_liste_blanche():
    ok, msg = _reg().call("send_email", {"to": "x@y.z"})
    assert not ok and "non autorise" in msg


def test_arguments_valides_strictement():
    ok, msg = _reg(cve_fn=lambda k, n: []).call("cve_lookup", {"keyword": "apache; rm -rf /"})
    assert not ok and "arguments invalides" in msg
    ok, _ = _reg(cve_fn=lambda k, n: [{"id": "CVE-2021-0001"}]).call("cve_lookup", {"keyword": "Apache Tomcat 9.0"})
    assert ok


def test_map_to_attack_regroupe_par_technique():
    ok, res = _reg().call("map_to_attack", {"description": "many failed logons then success"})
    assert ok and [r["technique_id"] for r in res] == ["T1110", "T1078"]   # T1110 apparait 2 fois


def test_analyze_logs():
    ok, res = _reg(logs_text="\n".join(intrusion())).call("analyze_logs", {})
    assert ok and len(res) == 5
    assert _reg().call("analyze_logs", {}) == (True, "aucun log fourni")


def test_erreur_d_outil_ne_plante_pas():
    def boom(k, n):
        raise RuntimeError("panne")
    ok, msg = _reg(cve_fn=boom).call("cve_lookup", {"keyword": "nginx"})
    assert not ok and "erreur" in msg


def test_schemas_pour_le_llm():
    names = [s["function"]["name"] for s in _reg().schemas()]
    assert names == ["search_corpus", "map_to_attack", "cve_lookup", "analyze_logs"]
