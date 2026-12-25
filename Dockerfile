# syntax=docker/dockerfile:1
# TraceOS single-container image: FastAPI API plus the built React dashboard.
FROM node:22-alpine AS frontend-build
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TRACEOS_ENV=production \
    TRACEOS_DATA_DIR=/app/backend/data \
    TRACEOS_ALLOWED_ROOTS=/app/backend/data/demo_lab \
    TRACEOS_HOST=0.0.0.0 \
    TRACEOS_PORT=8000

# Build tools are only needed if a dependency has no wheel for this platform.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt \
    && apt-get purge -y --auto-remove build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 traceos \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin traceos

COPY backend/ backend/
COPY integrations/ integrations/
COPY scripts/ scripts/
COPY --from=frontend-build /build/frontend/dist frontend/dist

# The data volume must be writable by the non-root user.
RUN mkdir -p backend/data/reports backend/data/demo_lab \
    && chown -R traceos:traceos backend/data

USER traceos
WORKDIR /app/backend
EXPOSE 8000
VOLUME ["/app/backend/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
