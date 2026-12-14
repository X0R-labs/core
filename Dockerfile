# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY packages/x0r-guard ./packages/x0r-guard
RUN pip install ./packages/x0r-guard

COPY pyproject.toml README.md ./
COPY src ./src
COPY examples/sdk_wrapper.py examples/policy.toml ./examples/

RUN pip install --upgrade pip && pip install ".[postgres]"

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/health')"

CMD ["x0r", "serve", "--host", "0.0.0.0", "--port", "8000"]
