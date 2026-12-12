# Image de l'API. Les donnees (index) sont construites pendant le build.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HF_HOME=/app/.cache/huggingface

WORKDIR /app

# PyTorch CPU (bien plus leger que la version GPU)
RUN pip install --index-url https://download.pytorch.org/whl/cpu torch

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install .

# Construction des donnees et de l'index dans l'image
RUN python -m soc_assistant.ingest.attack \
 && python -m soc_assistant.ingest.chunking \
 && python -m soc_assistant.index.store build \
 && rm -rf data/raw

# Utilisateur non root
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser

EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["uvicorn", "soc_assistant.api:app", "--host", "0.0.0.0", "--port", "8000"]
