"""Ingestion de MITRE ATT&CK Enterprise (format STIX 2.1).

Usage :
    python -m soc_assistant.ingest.attack            # telecharge (si absent) puis parse
    python -m soc_assistant.ingest.attack --force    # retelecharge

Sortie : data/processed/techniques.jsonl (une technique active par ligne).

Note : depuis ATT&CK v18, la detection n'est plus un champ texte de la technique.
Elle passe par des objets x-mitre-detection-strategy, relies a la technique par une
relation "detects", qui pointent vers des x-mitre-analytic (description + sources de logs).
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

import requests

from .models import Analytic, DetectionStrategy, LogSource, Mitigation, Technique

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
RAW_PATH = Path("data/raw/enterprise-attack.json")
OUT_PATH = Path("data/processed/techniques.jsonl")


# --------------------------------------------------------------------- utilitaires
def download(url: str = ATTACK_URL, dest: Path = RAW_PATH, force: bool = False) -> Path:
    """Telecharge le bundle STIX une seule fois (cache local)."""
    if dest.exists() and not force:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    resp = requests.get(url, timeout=120)
    resp.raise_for_status()
    dest.write_bytes(resp.content)
    return dest


_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_CODE = re.compile(r"</?code>")


def clean_text(text: str) -> str:
    """Retire les citations, garde le texte des liens markdown, nettoie le HTML <code>."""
    text = _CITATION.sub("", text)
    text = _MD_LINK.sub(r"\1", text)
    text = _CODE.sub("`", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _is_active(obj: dict) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def _mitre_ref(obj: dict) -> dict:
    """Reference externe 'mitre-attack' (identifiant T..., M..., DET..., AN...)."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref
    return {}


# --------------------------------------------------------------------- parsing
def parse_techniques(objects: list[dict]) -> list[Technique]:
    by_id = {o["id"]: o for o in objects}
    tactic_names = {
        o["x_mitre_shortname"]: o["name"]
        for o in objects if o["type"] == "x-mitre-tactic" and _is_active(o)
    }

    # relations utiles : strategie --detects--> technique ; mitigation --mitigates--> technique
    detected_by: dict[str, list[str]] = defaultdict(list)
    mitigated_by: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for rel in objects:
        if rel["type"] != "relationship" or not _is_active(rel):
            continue
        src = by_id.get(rel["source_ref"])
        if src is None or not _is_active(src):
            continue
        if rel["relationship_type"] == "detects" and src["type"] == "x-mitre-detection-strategy":
            detected_by[rel["target_ref"]].append(src["id"])
        elif rel["relationship_type"] == "mitigates" and src["type"] == "course-of-action":
            mitigated_by[rel["target_ref"]].append((src["id"], rel.get("description", "")))

    techniques = []
    for obj in objects:
        if obj["type"] != "attack-pattern" or not _is_active(obj):
            continue
        ref = _mitre_ref(obj)
        if not ref:
            continue
        tid = ref["external_id"]
        is_sub = bool(obj.get("x_mitre_is_subtechnique", False))

        detection = []
        for det_id in detected_by.get(obj["id"], []):
            det = by_id[det_id]
            analytics = []
            for an_id in det.get("x_mitre_analytic_refs", []):
                an = by_id.get(an_id)
                if an is None or not _is_active(an):
                    continue
                analytics.append(Analytic(
                    id=_mitre_ref(an).get("external_id", ""),
                    description=clean_text(an.get("description", "")),
                    platforms=an.get("x_mitre_platforms", []),
                    log_sources=[LogSource(name=s.get("name", ""), channel=s.get("channel", ""))
                                 for s in an.get("x_mitre_log_source_references", [])],
                ))
            det_ref = _mitre_ref(det)
            detection.append(DetectionStrategy(
                id=det_ref.get("external_id", ""), name=det["name"],
                url=det_ref.get("url", ""), analytics=analytics,
            ))

        mitigations = []
        for mit_id, rel_desc in mitigated_by.get(obj["id"], []):
            mit = by_id[mit_id]
            mitigations.append(Mitigation(
                id=_mitre_ref(mit).get("external_id", ""), name=mit["name"],
                description=clean_text(rel_desc or mit.get("description", "")),
            ))

        techniques.append(Technique(
            id=tid,
            name=obj["name"],
            url=ref.get("url", ""),
            description=clean_text(obj.get("description", "")),
            tactics=[tactic_names.get(p["phase_name"], p["phase_name"])
                     for p in obj.get("kill_chain_phases", [])
                     if p.get("kill_chain_name") == "mitre-attack"],
            platforms=obj.get("x_mitre_platforms", []),
            is_subtechnique=is_sub,
            parent_id=tid.split(".")[0] if is_sub else None,
            detection=detection,
            mitigations=mitigations,
        ))
    return sorted(techniques, key=lambda t: t.id)


def load_objects(path: Path = RAW_PATH) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)["objects"]


def attack_version(objects: list[dict]) -> str:
    for o in objects:
        if o["type"] == "x-mitre-collection":
            return o.get("x_mitre_version", "?")
    return "?"


def save_jsonl(techniques: list[Technique], path: Path = OUT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for t in techniques:
            f.write(t.model_dump_json() + "\n")


def load_jsonl(path: Path = OUT_PATH) -> list[Technique]:
    with open(path, encoding="utf-8") as f:
        return [Technique.model_validate_json(line) for line in f if line.strip()]


# --------------------------------------------------------------------- CLI
def main() -> None:
    ap = argparse.ArgumentParser(description="Ingestion MITRE ATT&CK Enterprise")
    ap.add_argument("--force", action="store_true", help="retelecharger le fichier")
    args = ap.parse_args()

    objects = load_objects(download(force=args.force))
    techniques = parse_techniques(objects)
    save_jsonl(techniques)

    n_sub = sum(t.is_subtechnique for t in techniques)
    n_det = sum(bool(t.detection) for t in techniques)
    n_mit = sum(bool(t.mitigations) for t in techniques)
    print(f"ATT&CK Enterprise v{attack_version(objects)}")
    print(f"{len(techniques)} techniques actives ({len(techniques) - n_sub} techniques, {n_sub} sous-techniques)")
    print(f"{n_det} avec strategie de detection, {n_mit} avec mitigations")
    print(f"-> {OUT_PATH}")


if __name__ == "__main__":
    main()
