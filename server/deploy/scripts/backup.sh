#!/usr/bin/env bash
# backup.sh -- dumps of the sheepdog database, kept in generations. Runs inside the "backup"
# service of compose.yml (a MariaDB image: it has mariadb-dump of the server's own version).
#
#   backup.sh run [SET]      dump now. SET is "daily" (default) or "pre-restore".
#                            A daily dump made on BACKUP_WEEKLY_DAY is also kept as a weekly one.
#   backup.sh check          exit 0 when the newest daily dump is younger than BACKUP_MAX_AGE_H
#   backup.sh list           what is kept
#   backup.sh latest [SET]   name of the newest dump of a set, e.g. daily/sheepdog-20270101T181500Z.sql.gz
#   backup.sh verify NAME    checksum and gzip integrity of one dump
#   backup.sh cat NAME       the dump as plain SQL on stdout (restore.sh pipes this into the server)
#
# Layout under /backups:   daily/  weekly/  pre-restore/   each  sheepdog-<UTC time>.sql.gz + .sha256
# Old generations are removed only after a new dump was written and verified, so a run of
# failures never eats into what is already there.
set -euo pipefail
umask 077

root=${BACKUP_ROOT:-/backups}
keep_daily=${BACKUP_KEEP_DAILY:-14}
keep_weekly=${BACKUP_KEEP_WEEKLY:-8}
keep_pre=5
weekly_day=${BACKUP_WEEKLY_DAY:-7}        # 1 = Monday ... 7 = Sunday, in the container's TZ
max_age_h=${BACKUP_MAX_AGE_H:-26}
db_host=${DB_HOST:-db}
db_name=${DB_NAME:-sheepdog}
db_user=${DB_USER:-sheepdog}

log() { echo "backup: $*"; }
die() { echo "backup: ERROR: $*" >&2; exit 1; }

safe_name() {  # only names this script produces; never a path that climbs out of /backups
    [[ $1 =~ ^(daily|weekly|pre-restore)/sheepdog-[0-9]{8}T[0-9]{6}Z\.sql\.gz$ ]] || die "not a dump name: $1"
    [ -f "$root/$1" ] || die "no such dump: $1"
}

dumps() {      # the dumps of a set, oldest first; nothing (and no error) when there are none
    { ls -1 "$root/$1"/sheepdog-*.sql.gz 2>/dev/null || true; } | sort
}

newest() {     # newest dump of a set, or nothing
    dumps "$1" | tail -n 1
}

prune() {      # prune SET KEEP
    local set=$1 keep=$2 f
    dumps "$set" | head -n "-$keep" | while read -r f; do
        rm -f -- "$f" "$f.sha256"
        log "removed old $set/$(basename "$f")"
    done
}

verify_file() {
    local f=$1
    gzip -t "$f" || die "$f is not a complete gzip file"
    gunzip -c "$f" | tail -n 1 | grep -q 'Dump completed' || die "$f does not end with mariadb-dump's completion line"
    if [ -f "$f.sha256" ]; then
        ( cd "$(dirname "$f")" && sha256sum --quiet -c "$(basename "$f").sha256" ) || die "$f does not match its checksum"
    fi
}

cmd_run() {
    local set=${1:-daily}
    case $set in daily|pre-restore) ;; *) die "unknown set: $set" ;; esac
    [ -n "${DB_PASSWORD:-}" ] || die "DB_PASSWORD is not set"
    mkdir -p "$root/daily" "$root/weekly" "$root/pre-restore"
    rm -f "$root"/*/*.partial          # left by a run that was killed half way

    # the password goes to mariadb-dump in a private file, not on its command line
    local cnf esc
    cnf=$(mktemp /tmp/backup-XXXXXX.cnf)
    trap 'rm -f "$cnf"' RETURN
    esc=${DB_PASSWORD//\\/\\\\}
    esc=${esc//\"/\\\"}
    printf '[client]\nhost=%s\nuser=%s\npassword="%s"\n' "$db_host" "$db_user" "$esc" > "$cnf"

    local name tmp final
    name="sheepdog-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
    final="$root/$set/$name"
    tmp="$final.partial"
    # --single-transaction: one consistent snapshot without blocking the app (InnoDB)
    if ! mariadb-dump --defaults-extra-file="$cnf" \
            --single-transaction --quick --skip-lock-tables --no-tablespaces \
            --routines --triggers --hex-blob --default-character-set=utf8mb4 \
            "$db_name" | gzip -c > "$tmp"; then
        rm -f "$tmp"
        die "mariadb-dump failed; nothing was removed"
    fi
    # in a subshell: verify_file exits on a bad file, and the partial file must not stay behind
    ( verify_file "$tmp" ) || { rm -f "$tmp"; die "the new dump is not usable; nothing was removed"; }
    mv "$tmp" "$final"
    ( cd "$root/$set" && sha256sum "$name" > "$name.sha256" )

    local tables
    tables=$(gunzip -c "$final" | grep -c '^CREATE TABLE' || true)
    log "wrote $set/$name ($(du -h "$final" | cut -f1), $tables tables)"
    [ "$tables" -gt 0 ] || log "WARNING: the dump holds no tables (has the app started once?)"

    if [ "$set" = daily ]; then
        if [ "$(date +%u)" = "$weekly_day" ]; then
            cp -p "$final" "$final.sha256" "$root/weekly/"
            log "kept as weekly/$name"
        fi
        prune daily "$keep_daily"
        prune weekly "$keep_weekly"
    else
        prune pre-restore "$keep_pre"
    fi
}

cmd_check() {
    local f age_h
    f=$(newest daily)
    [ -n "$f" ] || { echo "backup: no daily dump yet"; exit 1; }
    age_h=$(( ( $(date +%s) - $(stat -c %Y "$f") ) / 3600 ))
    if [ "$age_h" -ge "$max_age_h" ]; then
        echo "backup: newest dump $(basename "$f") is ${age_h}h old (limit ${max_age_h}h)"
        exit 1
    fi
    echo "backup: newest dump $(basename "$f") is ${age_h}h old"
}

cmd_list() {
    local set
    for set in daily weekly pre-restore; do
        echo "== $set"
        ( cd "$root/$set" 2>/dev/null && ls -lh --time-style=long-iso sheepdog-*.sql.gz 2>/dev/null | awk '{print "  " $8 "  " $5 "  " $6 " " $7}' ) || true
    done
}

case "${1:-}" in
    run)    cmd_run "${2:-daily}" ;;
    check)  cmd_check ;;
    list)   cmd_list ;;
    latest) set=${2:-daily}
            case $set in daily|weekly|pre-restore) ;; *) die "unknown set: $set" ;; esac
            f=$(newest "$set"); [ -n "$f" ] || die "no $set dump yet"; echo "$set/$(basename "$f")" ;;
    verify) safe_name "${2:-}"; verify_file "$root/$2"; log "$2 is intact" ;;
    cat)    safe_name "${2:-}"; gunzip -c "$root/$2" ;;
    *)      sed -n '2,13p' "$0" >&2; exit 2 ;;
esac
