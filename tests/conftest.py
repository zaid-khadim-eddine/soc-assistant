"""Mini bundle STIX synthetique : teste le parsing sans reseau."""
import pytest

REF = lambda eid, kind: {"source_name": "mitre-attack", "external_id": eid,
                         "url": f"https://attack.mitre.org/{kind}/{eid}"}


@pytest.fixture
def mini_bundle():
    return [
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Credential Access",
         "x_mitre_shortname": "credential-access", "external_references": [REF("TA0006", "tactics")]},
        # technique parente
        {"type": "attack-pattern", "id": "attack-pattern--parent", "name": "OS Credential Dumping",
         "description": "Dump credentials. (Citation: Foo 2020)",
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
         "x_mitre_platforms": ["Windows", "Linux"], "x_mitre_is_subtechnique": False,
         "external_references": [REF("T1003", "techniques")]},
        # sous-technique avec lien markdown, <code>, citation
        {"type": "attack-pattern", "id": "attack-pattern--lsass", "name": "LSASS Memory",
         "description": "Access [LSASS](https://attack.mitre.org/x) with <code>procdump</code>.(Citation: Bar)",
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
         "x_mitre_platforms": ["Windows"], "x_mitre_is_subtechnique": True,
         "external_references": [REF("T1003.001", "techniques")]},
        # technique revoquee et technique depreciee : a exclure
        {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Old", "revoked": True,
         "description": "x", "external_references": [REF("T9999", "techniques")]},
        {"type": "attack-pattern", "id": "attack-pattern--dep", "name": "Dep",
         "x_mitre_deprecated": True, "description": "x",
         "external_references": [REF("T9998", "techniques")]},
        # detection : strategie -> analytique
        {"type": "x-mitre-analytic", "id": "x-mitre-analytic--1",
         "description": "Detect handle access to lsass.exe.", "x_mitre_platforms": ["Windows"],
         "x_mitre_log_source_references": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=10"}],
         "external_references": [REF("AN0001", "detectionstrategies")]},
        {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--1",
         "name": "Detect LSASS access", "x_mitre_analytic_refs": ["x-mitre-analytic--1"],
         "external_references": [REF("DET0001", "detectionstrategies")]},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "detects",
         "source_ref": "x-mitre-detection-strategy--1", "target_ref": "attack-pattern--lsass"},
        # mitigation active, et mitigation depreciee a ignorer
        {"type": "course-of-action", "id": "course-of-action--1", "name": "Credential Access Protection",
         "description": "Generic.", "external_references": [REF("M1043", "mitigations")]},
        {"type": "relationship", "id": "relationship--2", "relationship_type": "mitigates",
         "source_ref": "course-of-action--1", "target_ref": "attack-pattern--lsass",
         "description": "Enable Credential Guard. (Citation: MS)"},
        {"type": "course-of-action", "id": "course-of-action--2", "name": "Old mitigation",
         "x_mitre_deprecated": True, "description": "x", "external_references": [REF("T1174", "mitigations")]},
        {"type": "relationship", "id": "relationship--3", "relationship_type": "mitigates",
         "source_ref": "course-of-action--2", "target_ref": "attack-pattern--lsass", "description": "x"},
    ]
