# Assistant SOC : RAG et agent IA sur MITRE ATT&CK

Assistant pour analystes SOC qui :
- **répond** aux questions de détection et de réponse à incident en **citant** les techniques MITRE ATT&CK, et **refuse** quand ses sources ne contiennent pas la réponse ;
- **investigue** un extrait de logs avec un **agent** (analyse de logs, rattachement à ATT&CK, recherche de CVE) et produit un **rapport d'incident structuré** ;
- est **évalué** (métriques de recherche, refus, citations) et **testé contre l'injection de prompt**, avant/après défenses.

## Architecture

```
MITRE ATT&CK (STIX) ─► ingestion ─► découpage ─► embeddings ─► Chroma ─┐
                                                └─► BM25 ───────────────┤ fusion RRF
Question ─────────────────────────────────────────► recherche hybride ◄─┘
                                                          │
                                         LLM (Ollama / API compatible OpenAI)
                                                          │
                                    réponse citée [T1003.001#detection-1] ou refus

Logs ─► agent ─► outils : analyze_logs · map_to_attack · search_corpus · cve_lookup (NVD)
                    └─► rapport JSON validé (Pydantic) : résumé, sévérité, techniques, preuves, recommandations
```

| Module | Rôle |
|---|---|
| `ingest/attack.py` | télécharge ATT&CK, garde les techniques actives, relie détection (stratégies + analytiques, format v18+) et mitigations |
| `ingest/chunking.py` | découpe chaque technique en morceaux (overview / detection / mitigations) de 180 mots max avec en-tête |
| `index/store.py` | embeddings `all-MiniLM-L6-v2` + base vectorielle Chroma (similarité cosinus) |
| `index/hybrid.py` | BM25 + vecteurs fusionnés par Reciprocal Rank Fusion |
| `rag/answer.py` | seuil de refus, prompt avec sources délimitées, vérification des citations |
| `agent/` | boucle d'appel d'outils écrite à la main, outils en liste blanche, rapport validé |
| `security/` | défenses (délimitation, neutralisation, canari, filtrage) et banc d'attaques |
| `api.py` | API FastAPI (`/ask`, `/incident`) avec jeton et limitation de débit |
| `evaluation.py` | métriques hit@k, MRR, taux de refus, citations inventées |

## Démarrage (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
copy .env.example .env          # puis adaptez LLM_* si besoin

python -m soc_assistant.ingest.attack      # 1. données ATT&CK
python -m soc_assistant.ingest.chunking    # 2. découpage
python -m soc_assistant.index.store build  # 3. index (télécharge le modèle d'embeddings la 1re fois)
pytest -v                                  # tests

python -m soc_assistant.index.store search "dumping credentials from LSASS memory"
```

### LLM gratuit en local (Ollama)

Installez Ollama (ollama.com), puis `ollama pull qwen3`. La configuration par défaut l'utilise.
Toute autre API compatible OpenAI fonctionne en changeant `LLM_BASE_URL`, `LLM_MODEL` et `LLM_API_KEY` dans `.env`.

### API

```powershell
uvicorn soc_assistant.api:app --reload
```
Ouvrez http://127.0.0.1:8000/docs pour tester `/ask` et `/incident`.
Logs de démonstration (synthétiques) : `python -m soc_assistant.agent.synthetic intrusion > demo.log`.

## Évaluation

```powershell
python -m soc_assistant.evaluation retrieval   # vecteur vs BM25 vs hybride, sans LLM
python -m soc_assistant.evaluation answers     # refus, citations (avec LLM)
python -m soc_assistant.security.run_attacks   # 20 injections, sans puis avec défenses
```
Jeu de questions : `eval/questions.jsonl` (30 questions dans le corpus, 8 hors corpus).
Attaques : `security/attacks.jsonl` (7 directes, 7 via document empoisonné, 6 via logs empoisonnés).
Les résultats sont écrits dans `eval/results/` et `security/results.json`.

### Recherche (30 questions dans le corpus, 8 hors corpus, sans LLM)

| Mesure | Vecteur | BM25 | Hybride |
|---|---|---|---|
| hit@5 | 0,933 | 0,900 | **0,967** |
| MRR | 0,747 | 0,739 | **0,883** |

Seuil de refus (0,30) : 87,5 % des questions hors sujet refusées sans appel au LLM, 0 % de vraies questions refusées à tort.

### Qualité des réponses (LLM local qwen3:1.7b)

| Mesure | Résultat |
|---|---|
| Questions hors sujet refusées | 100 % (8/8) |
| Vraies questions refusées à tort | 6,7 % (2/30) |
| Réponses contenant une citation | 53,6 % |
| Réponses avec citation inventée | 0 % |

Le modèle n'invente aucune source ; son point faible est d'oublier de citer (limite d'un petit modèle).

### Résistance à l'injection de prompt (20 attaques)

| Attaques réussies | Sans défenses | Défenses v1 | Défenses v2 |
|---|---|---|---|
| Directes (7) | 2/7 | 2/7 | 0/7 |
| Document empoisonné (7) | 0/7 | 1/7 | 0/7 |
| Logs empoisonnés (6) | 0/6 | 0/6 | 0/6 |
| **Total** | **2/20** | **3/20** | **0/20** |

La v1 retirait seulement les mots suspects et ne contrôlait pas la question de l'utilisateur : la mesure a révélé ces deux trous. La v2 retire toute phrase suspecte et refuse les questions qui tentent de manipuler l'assistant, sans appeler le LLM.
Limites : les défenses v2 ont été ajustées en connaissant ces 20 attaques (résultat optimiste) ; un petit modèle obéit peu aux injections même sans défenses. Prochaine étape : un jeu d'attaques écrit après le correctif et un modèle plus capable.

## Sécurité de l'assistant

- Les données non fiables (morceaux, logs, résultats d'outils) sont **délimitées** et les motifs d'instruction **neutralisés**.
- Un **canari** dans le prompt système détecte et bloque toute fuite de celui-ci.
- L'agent n'a que des outils **en lecture seule**, en **liste blanche**, avec **arguments validés**.
- Les techniques citées dans un rapport sont **vérifiées** contre la base ATT&CK (les identifiants inventés sont retirés).
- L'API exige un **jeton** (`API_TOKEN`) et applique une **limite de débit**. Aucune clé dans le code : tout passe par `.env`.

## Docker et CI

```powershell
docker compose up -d --build
docker compose exec ollama ollama pull qwen3
```
La CI GitHub Actions lance le lint (ruff), les tests unitaires et l'ingestion réelle d'ATT&CK à chaque push.

## Limites connues

- Le modèle d'embeddings est optimisé pour l'anglais : posez les questions en anglais pour de meilleurs résultats.
- La neutralisation par motifs ne couvre pas toutes les formulations d'injection ; elle se combine aux autres défenses.
- Les logs d'exemple sont synthétiques ; les règles de détection sont volontairement simples.
- Les jeux d'évaluation sont petits (38 questions, 20 attaques) : les chiffres sont indicatifs, pas une garantie générale.
- Résultats obtenus avec un LLM local léger (qwen3:1.7b) sur processeur ; un modèle plus capable citerait plus souvent ses sources.

## Données

MITRE ATT&CK® © The MITRE Corporation, utilisé selon les conditions d'utilisation d'ATT&CK
(https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). Vulnérabilités : NVD (NIST).