# syntax=docker/dockerfile:1
FROM python:3.12.7-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create non-root runtime user
RUN addgroup --system sentinel && adduser --system --ingroup sentinel sentinel

COPY requirements-runtime.lock pyproject.toml alembic.ini ./
COPY alembic ./alembic
COPY src ./src

# Install pinned runtime + build-backend dependencies (includes setuptools==84.2.1)
RUN pip install --no-cache-dir --no-deps -r requirements-runtime.lock \
    && pip install --no-cache-dir --no-deps --no-build-isolation -e .

USER sentinel

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]

CMD ["uvicorn", "sentinelvoice.main:app", "--host", "0.0.0.0", "--port", "8000"]
