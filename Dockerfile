FROM python:3.12-slim

WORKDIR /app

# Dependencies first — cached layer, only re-runs when requirements.txt changes
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App code only — no venv, no keys, no .env
COPY app/ ./app/

# Cloud Run sets $PORT at runtime (usually 8080)
# --workers 1 because Cloud Run scales via instances, not workers
CMD uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1
