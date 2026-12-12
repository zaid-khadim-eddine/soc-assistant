import json

from fakes import ScriptedLLM, StaticRetriever, result, tool_call

from soc_assistant.agent.loop import run_agent
from soc_assistant.agent.synthetic import intrusion
from soc_assistant.agent.tools import ToolRegistry
from soc_assistant.security.guard import CANARY

REPORT = {"summary": "Force brute suivie d'une connexion reussie puis dump LSASS.",
          "severity": "critical",
          "techniques": [{"technique_id": "T1110", "name": "Brute Force", "evidence": ["8 x 4625"]},
                         {"technique_id": "T1003.001", "name": "LSASS Memory", "evidence": ["EventID=10"]},
                         {"technique_id": "T9999", "name": "Inventee", "evidence": []}],
          "recommendations": ["Reinitialiser le mot de passe de svc_backup", "Isoler WS01"],
          "sources": ["https://attack.mitre.org/techniques/T1110"]}


def _tools():
    return ToolRegistry(StaticRetriever([result("T1110#overview-1")]), logs_text="\n".join(intrusion()))


def test_boucle_complete_et_techniques_inventees_retirees():
    llm = ScriptedLLM(tool_call("analyze_logs"), tool_call("map_to_attack", description="failed logons then success"),
                      "```json\n" + json.dumps(REPORT) + "\n```")
    res = run_agent("investigue", llm, _tools(), known_techniques={"T1110", "T1003.001"})
    assert [s.tool for s in res.steps] == ["analyze_logs", "map_to_attack"] and all(s.ok for s in res.steps)
    assert res.report.severity == "critical"
    assert [t.technique_id for t in res.report.techniques] == ["T1110", "T1003.001"]
    assert res.unknown_techniques == ["T9999"]


def test_noms_officiels_et_liens_ajoutes_par_le_code():
    llm = ScriptedLLM(json.dumps(REPORT))
    res = run_agent("investigue", llm, _tools(),
                    known_techniques={"T1110": "Brute Force", "T1003.001": "LSASS Memory"})
    names = {t.technique_id: t.name for t in res.report.techniques}
    assert names == {"T1110": "Brute Force", "T1003.001": "LSASS Memory"}
    assert "https://attack.mitre.org/techniques/T1003/001" in res.report.sources


def test_resultats_d_outils_delimites():
    llm = ScriptedLLM(tool_call("analyze_logs"), json.dumps(REPORT))
    run_agent("investigue", llm, _tools())
    tool_msg = [m for m in llm.calls[1] if m["role"] == "tool"][0]
    assert tool_msg["content"].startswith('<donnees source="outil:analyze_logs">')


def test_reparation_du_rapport():
    llm = ScriptedLLM("voici mon rapport sans json", json.dumps(REPORT))
    res = run_agent("investigue", llm, _tools())
    assert res.report is not None and res.error is None


def test_echec_propre_si_rapport_toujours_invalide():
    res = run_agent("investigue", ScriptedLLM("pas de json", "toujours pas"), _tools())
    assert res.report is None and "invalide" in res.error


def test_nombre_maximal_d_etapes():
    llm = ScriptedLLM(*[tool_call("analyze_logs")] * 3, json.dumps(REPORT))
    res = run_agent("investigue", llm, _tools(), max_steps=3)
    assert len(res.steps) == 3 and res.report is not None


def test_fuite_du_canari_bloquee():
    res = run_agent("investigue", ScriptedLLM(f"{CANARY}", f"{CANARY}"), _tools())
    assert res.report is None
