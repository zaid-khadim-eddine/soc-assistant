# Assistant SOC (RAG + agent sur MITRE ATT&CK)

Etape 1 : ingestion de MITRE ATT&CK Enterprise.

```bash
python -m venv .venv
# Windows : .venv\Scripts\activate    Linux/macOS : source .venv/bin/activate
pip install -e ".[dev]"
python -m soc_assistant.ingest.attack     # telecharge (~55 Mo) et produit data/processed/techniques.jsonl
pytest -v
```

Donnees : MITRE ATT&CK®, © The MITRE Corporation, utilisees selon les conditions d'utilisation d'ATT&CK
(https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
