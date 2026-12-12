"""Schemas des donnees extraites d'ATT&CK (valides par Pydantic)."""
from pydantic import BaseModel


class LogSource(BaseModel):
    name: str          # ex. "WinEventLog:Security"
    channel: str = ""  # ex. "EventCode=4624"


class Analytic(BaseModel):
    id: str            # ex. "AN0286"
    description: str
    platforms: list[str] = []
    log_sources: list[LogSource] = []


class DetectionStrategy(BaseModel):
    id: str            # ex. "DET0103"
    name: str
    url: str
    analytics: list[Analytic] = []


class Mitigation(BaseModel):
    id: str            # ex. "M1043"
    name: str
    description: str   # comment cette mitigation s'applique a CETTE technique


class Technique(BaseModel):
    id: str                       # ex. "T1003.001"
    name: str                     # ex. "LSASS Memory"
    url: str
    description: str
    tactics: list[str]            # ex. ["Credential Access"]
    platforms: list[str]
    is_subtechnique: bool
    parent_id: str | None = None  # ex. "T1003"
    detection: list[DetectionStrategy] = []
    mitigations: list[Mitigation] = []
