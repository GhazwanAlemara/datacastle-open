FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY ee ./ee

RUN pip install --no-cache-dir . && mkdir -p /app/data && useradd -m -u 10001 dcuser && chown -R dcuser:dcuser /app
USER dcuser

ENV DATACASTLE_DB_PATH=/app/data/datacastle.db
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health', timeout=3)"

CMD ["datacastle-open", "serve", "--port", "8090"]
