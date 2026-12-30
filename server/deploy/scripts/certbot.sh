#!/bin/sh
# certbot.sh issue | renew-loop | sync       (runs inside the "certbot" service of compose.yml)
#
#   issue       get the first certificate for SHEEPDOG_HOSTNAME from Let's Encrypt.
#               Running it accepts the Let's Encrypt Subscriber Agreement.
#               LETSENCRYPT_EMAIL (optional) is sent to Let's Encrypt as the account contact;
#               LETSENCRYPT_STAGING=1 uses the test CA (untrusted certificate, no rate limits).
#   renew-loop  what the service runs: "certbot renew" twice a day, for ever
#   sync        copy the current certificate to /certs, where the proxy reads it
#
# The proof of control is a file served by the proxy on port 80 (webroot), so port 80 of
# SHEEPDOG_HOSTNAME must reach this server from the internet. The proxy notices the new
# files in certs/ within half a minute and reloads by itself.
set -eu

host=${SHEEPDOG_HOSTNAME:?SHEEPDOG_HOSTNAME is not set}
webroot=/var/www/acme
live=/etc/letsencrypt/live/$host

log() { echo "certbot.sh: $*"; }

sync_certs() {
    [ -s "$live/fullchain.pem" ] && [ -s "$live/privkey.pem" ] || { log "no certificate for $host yet"; return 0; }
    if cmp -s "$live/fullchain.pem" /certs/fullchain.pem && cmp -s "$live/privkey.pem" /certs/privkey.pem; then
        return 0
    fi
    umask 077
    cp -L "$live/privkey.pem"   /certs/privkey.pem.new
    cp -L "$live/fullchain.pem" /certs/fullchain.pem.new
    mv /certs/privkey.pem.new   /certs/privkey.pem
    mv /certs/fullchain.pem.new /certs/fullchain.pem
    log "copied the certificate for $host to certs/"
}

case "${1:-}" in
    issue)
        set -- certonly --webroot -w "$webroot" -d "$host" --non-interactive --agree-tos --keep-until-expiring
        if [ -n "${LETSENCRYPT_EMAIL:-}" ]; then
            set -- "$@" -m "$LETSENCRYPT_EMAIL" --no-eff-email
        else
            set -- "$@" --register-unsafely-without-email
        fi
        [ "${LETSENCRYPT_STAGING:-0}" = 1 ] && set -- "$@" --staging
        certbot "$@"
        sync_certs
        ;;
    renew-loop)
        trap 'exit 0' TERM INT
        while :; do
            certbot renew --non-interactive || log "ERROR: renew failed (see above)"
            sync_certs || log "ERROR: could not copy the certificate to certs/"
            sleep 43200 & wait $!
        done
        ;;
    sync)
        sync_certs
        ;;
    *)
        sed -n '2,13p' "$0" >&2
        exit 2
        ;;
esac
