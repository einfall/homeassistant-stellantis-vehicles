FROM python:3.13-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir playwright==1.56.0 'cryptography>=46.0.5,<50' \
    && groupadd --gid 10001 browser && useradd --create-home --uid 10001 --gid 10001 browser
WORKDIR /app
COPY login.py /app/
ENTRYPOINT ["/usr/bin/tini","--","python","-I","-u","/app/login.py"]
