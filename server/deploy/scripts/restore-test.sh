#!/usr/bin/env bash
# restore-test.sh [NAME]        NAME as printed by "backup.sh list", default: the newest daily dump
#
# Proves that a dump can be restored, without touching the live data: loads it into a
# scratch database (sheepdog_restore_test) on the running server, compares it with the live
# database table by table, and drops the scratch database again. Run on the Docker host.
# Exit code 0 = the dump restores and holds every table the live database has.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dc="$here/../dc.sh"
scratch=sheepdog_restore_test
live=sheepdog

# SQL as root inside the db container; the root password never leaves that container
root_sql() { "$dc" exec -T db sh -c 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb -uroot "$@"' sh "$@"; }
in_backup() { "$dc" exec -T backup bash /scripts/backup.sh "$@"; }

name=${1:-$(in_backup latest | tr -d '\r')}
echo "restore-test: using $name"
in_backup verify "$name"

cleanup() { root_sql -e "DROP DATABASE IF EXISTS $scratch" || true; }
trap cleanup EXIT

root_sql -e "DROP DATABASE IF EXISTS $scratch; CREATE DATABASE $scratch CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
start=$(date +%s)
in_backup cat "$name" | root_sql "$scratch"
echo "restore-test: loaded in $(( $(date +%s) - start ))s"

tables() { root_sql -N -e "SELECT table_name FROM information_schema.tables WHERE table_schema='$1' ORDER BY table_name" | tr -d '\r'; }
count()  { root_sql -N -e "SELECT COUNT(*) FROM \`$1\`.\`$2\`" | tr -d '\r'; }

restored=$(tables "$scratch")
[ -n "$restored" ] || { echo "restore-test: FAILED: the dump restored no tables" >&2; exit 1; }
fail=0
printf '%-20s %12s %12s\n' table restored "live now"
for t in $(tables "$live"); do
    if echo "$restored" | grep -qx "$t"; then
        printf '%-20s %12s %12s\n' "$t" "$(count "$scratch" "$t")" "$(count "$live" "$t")"
    else
        printf '%-20s %12s %12s\n' "$t" MISSING "$(count "$live" "$t")"
        fail=1
    fi
done
# rows differ by whatever arrived (or was purged) since the dump; a missing table is the failure
if [ "$fail" -ne 0 ]; then
    echo "restore-test: FAILED: the dump lacks a table the live database has" >&2
    exit 1
fi
echo "restore-test: PASSED ($name restores; scratch database dropped)"
