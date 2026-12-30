FROM python:3.13-slim

# WEB_CONCURRENCY: number of gunicorn workers (override in compose)
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    WEB_CONCURRENCY=4

WORKDIR /app

# deploy/constraints.txt pins every version, so a rebuild gives the image that was tested
COPY requirements.txt deploy/constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

COPY app ./app
# the website. deploy/compose.yml lays the folder of the server over it, so that it can be changed while this runs
COPY site ./site

# non-root runtime. app/static must exist already: main.py creates it when missing,
# and this user cannot write under /app (the workers would all die at import).
RUN mkdir -p app/static && useradd --system --uid 10001 --no-create-home sheepdog
USER sheepdog

EXPOSE 8099

# gunicorn + uvicorn workers behind the reverse proxy.
# --forwarded-allow-ips=*: X-Forwarded-For/-Proto are believed from any peer, so this port
#   must only be reachable by the proxy (compose does not publish it) and the proxy must
#   overwrite those headers (deploy/nginx does).
# No access log here: the proxy writes it, with the real client address.
# /dev/shm: gunicorn's worker heartbeat files need a writable in-memory directory.
# --no-control-socket: the gunicornc management socket is not used; it would want a home directory.
CMD ["gunicorn", "app.main:app", \
     "-k", "uvicorn.workers.UvicornWorker", \
     "-b", "0.0.0.0:8099", \
     "--forwarded-allow-ips=*", \
     "--worker-tmp-dir", "/dev/shm", \
     "--no-control-socket", \
     "--timeout", "60", \
     "--graceful-timeout", "30", \
     "--error-logfile", "-"]
