# ============================================
# Guardio Insight Backend — Production Dockerfile
# ============================================
FROM python:3.10-slim

# System deps for Scapy + psutil
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps first (Docker cache layer)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

# Copy app code
COPY . .

# Create required directories
RUN mkdir -p logs uploads ml_models/backups

# Default port
EXPOSE 5000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/api/health')"

# Production entry — Gunicorn with 4 workers
CMD ["gunicorn", "--bind", "0.0.0.0:5000", \
     "--workers", "4", \
     "--timeout", "120", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "app:app"]
