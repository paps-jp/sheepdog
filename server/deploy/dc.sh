#!/usr/bin/env bash
# docker compose for the production stack, always with the same two files:
#   server/.env             secrets and settings (copy of server/.env.example; never in Git)
#   server/deploy/compose.yml
# Use it wherever you would type "docker compose":   deploy/dc.sh up -d   deploy/dc.sh ps
#
# (server/docker-compose.yml is the older http-only stack for trying things locally;
#  a plain "docker compose" run from server/ would start that one, not this.)
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
env_file=${SHEEPDOG_ENV_FILE:-$here/../.env}
if command -v cygpath >/dev/null 2>&1; then   # Git Bash on Windows: docker.exe wants C:/ paths
    here=$(cygpath -m "$here")
    env_file=$(cygpath -m "$env_file")
fi
if [ ! -f "$env_file" ]; then
    echo "dc.sh: $env_file not found. Copy server/.env.example to server/.env and fill it in." >&2
    exit 1
fi
exec docker compose --env-file "$env_file" -f "$here/compose.yml" "$@"
