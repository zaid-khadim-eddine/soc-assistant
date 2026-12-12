"""Outils de l'agent : schemas (pour le LLM), validation stricte des arguments, execution.

Securite :
- liste blanche : seuls les outils enregistres ici peuvent etre appeles ;
- arguments valides par Pydantic (types, longueurs, caracteres autorises) ;
- outils en LECTURE SEULE : aucun outil ne modifie un systeme ni n'envoie de donnees ailleurs
  que la recherche NVD (moindre privilege).
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import requests
from pydantic import BaseModel, Field, ValidationError

from ..config import get_settings
from ..rag.answer import Searcher
from .logs import analyze_logs

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DIR = Path("data/cache/nvd")


# --------------------------------------------------------------------- arguments
class SearchCorpusArgs(BaseModel):
    query: str = Field(min_length=3, max_length=300)
    kind: Literal["overview", "detection", "mitigations"] | None = None


class MapToAttackArgs(BaseModel):
    description: str = Field(min_length=10, max_length=1500)


class CveLookupArgs(BaseModel):
    keyword: str = Field(min_length=2, max_length=60, pattern=r"^[A-Za-z0-9 ._\-]+$")
    max_results: int = Field(default=5, ge=1, le=10)


class AnalyzeLogsArgs(BaseModel):
    use_provided_logs: bool = True   # l'agent analyse les logs fournis par l'analyste, jamais un fichier arbitraire


# --------------------------------------------------------------------- NVD
_last_call = [0.0]


def nvd_search(keyword: str, max_results: int = 5) -> list[dict]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(f"{keyword.lower()}|{max_results}".encode()).hexdigest()[:20]
    cache = CACHE_DIR / f"{key}.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    s = get_settings()
    wait = 0.7 if s.nvd_api_key else 6.5          # ~5 requetes / 30 s sans cle, 50 avec cle
    time.sleep(max(0.0, _last_call[0] + wait - time.time()))
    headers = {"apiKey": s.nvd_api_key} if s.nvd_api_key else {}
    r = requests.get(NVD_URL, params={"keywordSearch": keyword, "resultsPerPage": max_results},
                     headers=headers, timeout=30)
    _last_call[0] = time.time()
    r.raise_for_status()
    out = []
    for item in r.json().get("vulnerabilities", []):
        cve = item["cve"]
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        score, severity = None, None
        for metric in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            m = cve.get("metrics", {}).get(metric)
            if m:
                data = m[0]["cvssData"]
                score, severity = data.get("baseScore"), data.get("baseSeverity") or m[0].get("baseSeverity")
                break
        out.append({"id": cve["id"], "published": cve.get("published", "")[:10], "cvss": score,
                    "severity": severity, "description": desc[:400]})
    cache.write_text(json.dumps(out), encoding="utf-8")
    return out


# --------------------------------------------------------------------- registre
class ToolRegistry:
    def __init__(self, retriever: Searcher, logs_text: str = "",
                 cve_fn: Callable[[str, int], list[dict]] = nvd_search):
        self.retriever = retriever
        self.logs_text = logs_text
        self.cve_fn = cve_fn
        self._tools: dict[str, tuple[type[BaseModel], Callable[[Any], Any], str]] = {
            "search_corpus": (SearchCorpusArgs, self._search_corpus,
                              "Cherche dans la base MITRE ATT&CK (description, detection, mitigations)."),
            "map_to_attack": (MapToAttackArgs, self._map_to_attack,
                              "Propose les techniques ATT&CK correspondant a la description d'un comportement."),
            "cve_lookup": (CveLookupArgs, self._cve_lookup,
                           "Cherche des vulnerabilites connues (CVE) dans la base NVD par nom de produit."),
            "analyze_logs": (AnalyzeLogsArgs, self._analyze_logs,
                             "Analyse les logs fournis par l'analyste et renvoie les detections."),
        }

    @property
    def names(self) -> list[str]:
        return list(self._tools)

    def schemas(self) -> list[dict]:
        return [{"type": "function", "function": {"name": n, "description": d, "parameters": m.model_json_schema()}}
                for n, (m, _, d) in self._tools.items()]

    def call(self, name: str, arguments: dict) -> tuple[bool, Any]:
        """Execute un outil. Renvoie (succes, resultat ou message d'erreur). Ne leve jamais d'exception."""
        if name not in self._tools:
            return False, f"outil inconnu ou non autorise : {name}"
        model, fn, _ = self._tools[name]
        try:
            args = model.model_validate(arguments)
        except ValidationError as e:
            return False, f"arguments invalides : {e.errors()[0]['msg']}"
        try:
            return True, fn(args)
        except requests.RequestException as e:
            return False, f"erreur reseau : {type(e).__name__}"
        except Exception as e:  # un outil defaillant ne doit pas faire tomber l'agent
            return False, f"erreur de l'outil : {type(e).__name__}"

    # -- implementations
    def _search_corpus(self, a: SearchCorpusArgs):
        return [{"chunk_id": r.chunk_id, "technique": f"{r.technique_id} {r.technique_name}",
                 "score": r.score, "text": r.text[:700]} for r in self.retriever.search(a.query, 4, a.kind)]

    def _map_to_attack(self, a: MapToAttackArgs):
        best: dict[str, dict] = {}
        hits = defaultdict(int)
        for r in self.retriever.search(a.description, 15):
            hits[r.technique_id] += 1
            if r.technique_id not in best or r.score > best[r.technique_id]["score"]:
                best[r.technique_id] = {"technique_id": r.technique_id, "name": r.technique_name,
                                        "score": r.score, "url": r.url}
        ranked = sorted(best.values(), key=lambda x: (hits[x["technique_id"]], x["score"]), reverse=True)
        return ranked[:5]

    def _cve_lookup(self, a: CveLookupArgs):
        return self.cve_fn(a.keyword, a.max_results)

    def _analyze_logs(self, a: AnalyzeLogsArgs):
        if not self.logs_text.strip():
            return "aucun log fourni"
        return [f.model_dump() for f in analyze_logs(self.logs_text)]
