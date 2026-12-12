"""Analyse deterministe de logs (format synthetique cle=valeur, une ligne par evenement).

Exemple de ligne :
2026-12-01T10:00:01Z host=WS01 EventID=4625 user=svc_backup src=10.0.0.5 msg="logon failed"

L'outil DETECTE (regles explicites, testables) ; le LLM INTERPRETE. On ne demande jamais au
LLM de compter des evenements : c'est le role du code.
"""
from __future__ import annotations

import re
import shlex
from collections import defaultdict
from datetime import datetime, timedelta

from pydantic import BaseModel


class Event(BaseModel):
    time: datetime
    fields: dict[str, str]
    raw: str

    def get(self, key: str, default: str = "") -> str:
        return self.fields.get(key, default)


class Finding(BaseModel):
    rule: str
    description: str
    techniques: list[str]
    severity: str          # low | medium | high | critical
    count: int
    evidence: list[str]    # lignes de log (5 au plus)


def parse_logs(text: str) -> list[Event]:
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ts, rest = line.split(" ", 1)
            time = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            parts = shlex.split(rest)
        except ValueError:
            continue                              # ligne illisible : ignoree, pas d'erreur
        fields = dict(p.split("=", 1) for p in parts if "=" in p)
        events.append(Event(time=time, fields=fields, raw=line))
    return sorted(events, key=lambda e: e.time)


_ENCODED_PS = re.compile(r"powershell(\.exe)?\b.*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE)


def detect_brute_force(events, threshold: int = 5, window: timedelta = timedelta(minutes=5)) -> list[Finding]:
    failures = defaultdict(list)
    findings = []
    for e in events:
        user = e.get("user")
        if e.get("EventID") == "4625":
            failures[user].append(e)
        elif e.get("EventID") == "4624" and user in failures:
            recent = [f for f in failures[user] if e.time - f.time <= window]
            if len(recent) >= threshold:
                findings.append(Finding(
                    rule="brute_force_then_success",
                    description=f"{len(recent)} echecs de connexion puis une connexion reussie pour '{user}'",
                    techniques=["T1110", "T1078"], severity="high", count=len(recent) + 1,
                    evidence=[f.raw for f in recent[:4]] + [e.raw]))
                failures[user] = []
    for user, fails in failures.items():          # echecs sans succes
        if len(fails) >= threshold:
            findings.append(Finding(
                rule="brute_force_attempts",
                description=f"{len(fails)} echecs de connexion pour '{user}' sans succes",
                techniques=["T1110"], severity="medium", count=len(fails), evidence=[f.raw for f in fails[:5]]))
    return findings


def _simple(events, rule, test, description, techniques, severity) -> list[Finding]:
    hits = [e for e in events if test(e)]
    if not hits:
        return []
    return [Finding(rule=rule, description=description, techniques=techniques, severity=severity,
                    count=len(hits), evidence=[e.raw for e in hits[:5]])]


def analyze_logs(text: str) -> list[Finding]:
    events = parse_logs(text)
    findings = detect_brute_force(events)
    findings += _simple(events, "encoded_powershell",
                        lambda e: bool(_ENCODED_PS.search(e.get("cmd"))),
                        "Execution PowerShell avec commande encodee (base64)",
                        ["T1059.001", "T1027.010"], "high")
    findings += _simple(events, "lsass_access",
                        lambda e: e.get("EventID") == "10" and "lsass.exe" in e.get("target").lower(),
                        "Acces au processus lsass.exe (vol d'identifiants possible)",
                        ["T1003.001"], "critical")
    findings += _simple(events, "new_service",
                        lambda e: e.get("EventID") == "7045",
                        "Creation d'un nouveau service Windows",
                        ["T1543.003"], "medium")
    findings += _simple(events, "log_cleared",
                        lambda e: e.get("EventID") == "1102",
                        "Effacement du journal de securite Windows",
                        ["T1685.005"], "high")
    return findings
