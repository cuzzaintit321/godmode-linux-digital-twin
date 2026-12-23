FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN python -m pip install --no-cache-dir --upgrade pip
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN groupadd --gid 10001 --system godmode \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin godmode \
    && mkdir -p /app/data \
    && chown godmode:godmode /app/data \
    && chmod 750 /app/data

COPY server/ ./server/
COPY frontend/ ./frontend/

USER godmode

EXPOSE 8383

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8383/health', timeout=3)"]

CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8383", "--no-server-header", "--no-proxy-headers"]
