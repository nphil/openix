FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY acme_client.py server.py ./

RUN mkdir -p /data && useradd -r -u 10001 openix && chown -R openix:openix /data /app
USER openix

ENV OPENIX_BIND_HOST=0.0.0.0 \
    OPENIX_BIND_PORT=8080 \
    OPENIX_DATA_DIR=/data \
    OPENIX_BASE_DOMAIN=ox.15ch.uk

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"

CMD ["python3", "server.py"]
