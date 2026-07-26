FROM python:3.12-slim

WORKDIR /app

# WeasyPrint (invoice PDF rendering) needs Pango/Cairo/GObject at the system
# level — pure pip install isn't enough, unlike xhtml2pdf which it replaced.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 libpangocairo-1.0-0 libcairo2 libgdk-pixbuf-2.0-0 \
    libffi-dev shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

# Dependencies first — cached layer, only re-runs when requirements.txt changes
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App code only — no venv, no keys, no .env
COPY app/ ./app/

# Cloud Run sets $PORT at runtime (usually 8080)
# --workers 1 because Cloud Run scales via instances, not workers
CMD uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1
