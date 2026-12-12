"""Rapport d'incident structure, valide par Pydantic."""
from __future__ import annotations

import json
import re
from typing import Literal

from pydantic import BaseModel, Field


class TechniqueEvidence(BaseModel):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str
    evidence: list[str] = Field(default_factory=list, max_length=5)


class IncidentReport(BaseModel):
    summary: str = Field(min_length=10, max_length=2000)
    severity: Literal["low", "medium", "high", "critical"]
    techniques: list[TechniqueEvidence]
    recommendations: list[str] = Field(min_length=1, max_length=10)
    sources: list[str] = Field(default_factory=list)   # URL ATT&CK / identifiants de morceaux


_JSON = re.compile(r"\{.*\}", re.DOTALL)


def parse_report(text: str) -> IncidentReport:
    """Extrait et valide le JSON d'un rapport (tolere les balises ```json autour)."""
    m = _JSON.search(text)
    if not m:
        raise ValueError("aucun objet JSON trouve")
    return IncidentReport.model_validate(json.loads(m.group(0)))
