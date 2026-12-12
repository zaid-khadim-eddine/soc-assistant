"""Transformation de textes en vecteurs (embeddings)."""
from __future__ import annotations

from typing import Protocol

import numpy as np

DEFAULT_MODEL = "sentence-transformers/all-MiniLM-L6-v2"


class Embedder(Protocol):
    """Tout objet qui sait transformer une liste de textes en vecteurs normalises."""

    name: str

    def encode(self, texts: list[str]) -> np.ndarray: ...


class SentenceTransformerEmbedder:
    """Modele d'embeddings local (telecharge une seule fois, puis mis en cache)."""

    def __init__(self, model_name: str = DEFAULT_MODEL, batch_size: int = 64):
        from sentence_transformers import SentenceTransformer  # import lourd : seulement si utilise

        self.name = model_name
        self.batch_size = batch_size
        self.model = SentenceTransformer(model_name)

    def encode(self, texts: list[str]) -> np.ndarray:
        # normalize_embeddings=True : chaque vecteur a une longueur 1,
        # donc le produit scalaire de deux vecteurs = leur similarite cosinus.
        return self.model.encode(
            texts, batch_size=self.batch_size, normalize_embeddings=True,
            show_progress_bar=len(texts) > 100, convert_to_numpy=True,
        )
