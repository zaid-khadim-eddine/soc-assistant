"""Configuration lue dans les variables d'environnement (fichier .env accepte).

Variables :
    LLM_BASE_URL   URL d'une API compatible OpenAI (defaut : Ollama local)
    LLM_MODEL      nom du modele (defaut : qwen3)
    LLM_API_KEY    cle API si le fournisseur en demande une (jamais dans le code !)
    LLM_TIMEOUT    delai max d'une reponse du LLM, en secondes (defaut 600 : un LLM local sur CPU est lent)
    LLM_NO_THINK   true = desactive le raisonnement long de qwen3 (beaucoup plus rapide)
    API_TOKEN      jeton exige par l'API FastAPI (vide = pas d'authentification, dev uniquement)
    NVD_API_KEY    cle gratuite NVD (optionnelle, augmente la limite de debit)
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # python-dotenv est optionnel
    pass


@dataclass(frozen=True)
class Settings:
    llm_base_url: str = field(default_factory=lambda: os.getenv("LLM_BASE_URL", "http://localhost:11434/v1"))
    llm_model: str = field(default_factory=lambda: os.getenv("LLM_MODEL", "qwen3"))
    llm_api_key: str = field(default_factory=lambda: os.getenv("LLM_API_KEY", "ollama"))
    llm_timeout: int = field(default_factory=lambda: int(os.getenv("LLM_TIMEOUT", "600")))
    llm_no_think: bool = field(default_factory=lambda: os.getenv("LLM_NO_THINK", "true").lower() == "true")
    api_token: str = field(default_factory=lambda: os.getenv("API_TOKEN", ""))
    nvd_api_key: str = field(default_factory=lambda: os.getenv("NVD_API_KEY", ""))
    retrieval_k: int = field(default_factory=lambda: int(os.getenv("RETRIEVAL_K", "5")))
    min_score: float = field(default_factory=lambda: float(os.getenv("MIN_SCORE", "0.30")))


def get_settings() -> Settings:
    return Settings()
