#!/usr/bin/env bash
# restore.sh NAME [--yes]       NAME as printed by "backup.sh list", e.g. daily/sheepdog-20270101T181500Z.sql.gz
#
# REPLACES the live database with a dump. Run on the Docker host. In order:
#   1. checks the dump (checksum, complete)
#   2. asks you to type the database name (skipped with --yes)
#   3. stops the app and the purge job, so nothing writes while the data is replaced
#   4. dumps the current data to pre-restore/ -- the way back if this was the wrong dump
#   5. drops and recreates the database, loads the dump
#   6. starts the app again (it adds any column the dump predates) and waits until it is healthy
# If step 5 fails the app stays stopped; run this again with the pre-restore dump it names.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dc="$here/../dc.sh"
db=sheepdog

root_sql() { "$dc" exec -T db sh -c 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb -uroot "$@"' sh "$@"; }
in_backup() { "$dc" exec -T backup bash /scripts/backup.sh "$@"; }

name=${1:?usage: restore.sh NAME [--yes]   (see: deploy/dc.sh exec backup bash /scripts/backup.sh list)}
in_backup verify "$name"

if [ "${2:-}" != "--yes" ]; then
    echo "This replaces ALL data in the live database '$db' with $name."
    echo "Everything received since that dump is lost (a copy of the current data is kept in pre-restore/)."
    read -r -p "Type the database name to go on: " answer
    [ "$answer" = "$db" ] || { echo "restore: not confirmed, nothing changed"; exit 1; }
fi

echo "restore: stopping app and purge"
"$dc" stop app purge

echo "restore: saving the current data first"
in_backup run pre-restore
safety=$(in_backup latest pre-restore | tr -d '\r')

echo "restore: loading $name"
root_sql -e "DROP DATABASE IF EXISTS $db; CREATE DATABASE $db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
if ! in_backup cat "$name" | root_sql "$db"; then
    echo "restore: FAILED while loading. The app is still stopped and the database is incomplete." >&2
    echo "restore: to go back to the data from before:  $0 $safety" >&2
    exit 1
fi

echo "restore: starting app and purge"
"$dc" up -d app purge
for _ in $(seq 1 30); do
    state=$("$dc" ps app --format '{{.Health}}' | tr -d '\r')
    [ "$state" = healthy ] && break
    sleep 2
done
[ "$state" = healthy ] || { echo "restore: the app did not become healthy; see: deploy/dc.sh logs app" >&2; exit 1; }

root_sql -N -e "SELECT CONCAT(table_name, ': ', table_rows, ' rows (estimate)') FROM information_schema.tables WHERE table_schema='$db' ORDER BY table_name"
echo "restore: done. Restored $name; the data from before is in $safety"
