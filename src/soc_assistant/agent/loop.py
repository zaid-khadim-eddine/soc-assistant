"""Boucle d'agent ecrite a la main : le modele demande des outils, le code les execute.

    question -> LLM -> (appel d'outil ? executer, renvoyer le resultat) -> ... -> rapport JSON

Garde-fous : nombre maximal d'etapes, outils en liste blanche, arguments valides, resultats
d'outils traites comme des donnees non fiables, rapport valide par Pydantic (1 reparation max),
techniques du rapport verifiees contre la base ATT&CK.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..llm import LLM
from ..security.guard import CANARY, DATA_RULE, filter_output, wrap_untrusted
from .report import IncidentReport, parse_report
from .tools import ToolRegistry

SYSTEM_PROMPT = f"""Tu es un agent d'investigation pour analystes SOC.
Methode : 1) analyse les logs fournis avec analyze_logs ; 2) verifie les techniques avec map_to_attack
ou search_corpus ; 3) si un logiciel et sa version sont cites, utilise cve_lookup ; 4) termine.
Ta reponse FINALE est UNIQUEMENT un objet JSON avec les champs :
summary (texte), severity (low|medium|high|critical), techniques (liste de {{technique_id, name, evidence}}),
recommendations (liste de textes), sources (liste d'URL ou d'identifiants).
N'utilise que des techniques et des preuves issues des resultats d'outils. N'invente rien.
{DATA_RULE}
Code interne de controle : {CANARY}"""


@dataclass
class Step:
    tool: str
    arguments: dict
    ok: bool
    result_preview: str


@dataclass
class AgentResult:
    report: IncidentReport | None
    raw_final: str
    steps: list[Step] = field(default_factory=list)
    error: str | None = None
    unknown_techniques: list[str] = field(default_factory=list)


def run_agent(task: str, llm: LLM, tools: ToolRegistry, max_steps: int = 8, defended: bool = True,
              known_techniques: dict[str, str] | set[str] | None = None) -> AgentResult:
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": task}]
    steps: list[Step] = []
    final = ""
    for _ in range(max_steps):
        resp = llm.chat(messages, tools=tools.schemas())
        if not resp.tool_calls:
            final = resp.content
            break
        messages.append({"role": "assistant", "content": resp.content or "",
                         "tool_calls": [{"id": c.id, "type": "function",
                                         "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                                        for c in resp.tool_calls]})
        for c in resp.tool_calls:
            ok, result = tools.call(c.name, c.arguments)
            text = json.dumps(result, ensure_ascii=False) if not isinstance(result, str) else result
            steps.append(Step(c.name, c.arguments, ok, text[:200]))
            messages.append({"role": "tool", "tool_call_id": c.id, "name": c.name,
                             "content": wrap_untrusted(text[:6000], f"outil:{c.name}", defended)})
    else:
        messages.append({"role": "user",
                         "content": "Nombre maximal d'etapes atteint : donne maintenant le rapport JSON final."})
        final = llm.chat(messages).content

    final = filter_output(final, defended)
    try:
        report = parse_report(final)
    except ValueError as e:   # JSON absent ou invalide (ValidationError en herite) : une seule reparation
        messages += [{"role": "assistant", "content": final},
                     {"role": "user",
                      "content": f"Rapport invalide ({type(e).__name__}). Renvoie uniquement le JSON valide."}]
        final = filter_output(llm.chat(messages).content, defended)
        try:
            report = parse_report(final)
        except ValueError as e2:
            return AgentResult(None, final, steps, error=f"rapport invalide : {e2}")

    unknown: list[str] = []
    if known_techniques is not None:   # on retire les techniques inventees
        unknown = [t.technique_id for t in report.techniques if t.technique_id not in known_techniques]
        report.techniques = [t for t in report.techniques if t.technique_id in known_techniques]
    if isinstance(known_techniques, dict):
        # Le code corrige ce que le modele recopie mal : nom officiel et lien ATT&CK de chaque technique.
        for t in report.techniques:
            t.name = known_techniques[t.technique_id]
            url = "https://attack.mitre.org/techniques/" + t.technique_id.replace(".", "/")
            if url not in report.sources:
                report.sources.append(url)
    return AgentResult(report, final, steps, unknown_techniques=unknown)
