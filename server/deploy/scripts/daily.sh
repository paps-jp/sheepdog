#!/usr/bin/env bash
# daily.sh HH:MM command [args...]
#
# Runs the command once a day at HH:MM (the container's TZ), for as long as the container
# lives. Used by the backup and purge services of compose.yml instead of a cron on the host,
# so that "docker compose up -d" is all it takes to have them scheduled.
#
#   DAILY_START_CHECK   optional command, run once at start; when it fails the job runs
#                       right away (backup: "is there a dump newer than a day?")
#   daily.sh --next HH:MM   prints how many seconds are left until HH:MM, and exits
set -u

log() { echo "daily[$(date +%Y-%m-%dT%H:%M:%S%z)]: $*"; }

seconds_until() {
    local now target
    now=$(date +%s)
    target=$(date -d "today $1" +%s)
    (( target <= now )) && target=$(date -d "tomorrow $1" +%s)
    echo $(( target - now ))
}

check_time() {
    [[ $1 =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || { echo "daily: bad time '$1' (want HH:MM, 24 h)" >&2; exit 2; }
}

if [ "${1:-}" = "--next" ]; then
    check_time "${2:-}"
    seconds_until "$2"
    exit 0
fi

at=${1:?usage: daily.sh HH:MM command [args...]}
shift
check_time "$at"
[ $# -gt 0 ] || { echo "daily: no command given" >&2; exit 2; }

run_job() {
    local try
    for try in 1 2 3; do
        log "running: $*"
        if "$@"; then
            log "done"
            return 0
        fi
        log "FAILED (attempt $try of 3)"
        [ "$try" -lt 3 ] && { sleep "${DAILY_RETRY_SECONDS:-900}" & wait $!; }
    done
    log "ERROR: giving up until the next scheduled run"
    return 1
}

# stop at once when the container is stopped (sleep runs in the background for that reason)
trap 'exit 0' TERM INT

if [ -n "${DAILY_START_CHECK:-}" ] && ! bash -c "$DAILY_START_CHECK" >/dev/null 2>&1; then
    log "start check failed, running now instead of waiting for $at"
    run_job "$@"
fi

while :; do
    wait_s=$(seconds_until "$at")
    log "next run at $at ($(date +%Z)), in ${wait_s}s"
    sleep "$wait_s" & wait $!
    run_job "$@"
done
