#!/bin/sh
# Entry point of the proxy container:  start.sh direct|tunnel|behind
#
# direct: writes the nginx configuration, with the port-443 part only when a certificate is
#   there, then watches certs/ and reloads nginx when the certificate appears or is renewed.
#   Without a certificate only port 80 answers (the Let's Encrypt challenge), so the first
#   certificate can be obtained with the stack already running.
# tunnel: writes the configuration for running behind cloudflared.
# behind: writes the configuration for running behind another reverse proxy on this host.
set -eu

mode=${1:?usage: start.sh direct|tunnel|behind}
src=/etc/nginx/sheepdog
conf=/etc/nginx/conf.d/default.conf
crt=/etc/nginx/certs/fullchain.pem
key=/etc/nginx/certs/privkey.pem

log() { echo "proxy: $*" >&2; }

case "${SHEEPDOG_HOSTNAME:-}" in
    ""|*[!A-Za-z0-9.-]*) log "SHEEPDOG_HOSTNAME must be a host name such as console.example.org"; exit 1 ;;
esac
export SHEEPDOG_HOSTNAME

cert_sig() {   # changes whenever either file changes; "none" while one is missing
    if [ -s "$crt" ] && [ -s "$key" ]; then cat "$crt" "$key" | cksum; else echo none; fi
}

render() {     # render <tls: yes|no> <to file>
    envsubst '${SHEEPDOG_HOSTNAME}' < "$src/direct.conf.template" > "$2"
    if [ "$1" = yes ]; then
        envsubst '${SHEEPDOG_HOSTNAME}' < "$src/direct-tls.conf.template" >> "$2"
    fi
}

if [ "$mode" = tunnel ]; then
    envsubst '${SHEEPDOG_HOSTNAME}' < "$src/tunnel.conf.template" > "$conf"
    log "tunnel mode: listening on 8080 for cloudflared, host $SHEEPDOG_HOSTNAME"
    exec nginx -g 'daemon off;'
fi
if [ "$mode" = behind ]; then
    envsubst '${SHEEPDOG_HOSTNAME}' < "$src/behind.conf.template" > "$conf"
    log "behind mode: listening on 8080 for the proxy in front, host $SHEEPDOG_HOSTNAME"
    exec nginx -g 'daemon off;'
fi
[ "$mode" = direct ] || { log "unknown mode '$mode'"; exit 1; }

applied=$(cert_sig)
if [ "$applied" = none ]; then
    render no "$conf"
    log "no certificate in certs/ yet: only port 80 answers (ACME challenge) until one appears"
else
    render yes "$conf"
    if ! nginx -t 2>/dev/null; then
        nginx -t || true
        log "ERROR: the certificate in certs/ is not usable; serving port 80 only until it is replaced"
        render no "$conf"
        applied=broken
    else
        log "direct mode: TLS on 443 for $SHEEPDOG_HOSTNAME"
    fi
fi

# Reload when the certificate changes. A pair nginx rejects (half-copied, wrong key) is not
# applied: the running configuration stays, and the next change is tried again.
(
    tried=$applied
    while sleep "${CERT_WATCH_SECONDS:-30}"; do
        now=$(cert_sig)
        [ "$now" = "$tried" ] && continue
        tried=$now
        [ "$now" = none ] && continue          # files removed: keep what is running
        cp "$conf" /tmp/default.conf.prev
        render yes "$conf"
        if nginx -t 2>/tmp/nginx-test.err; then
            nginx -s reload
            log "certificate changed: reloaded"
        else
            cat /tmp/nginx-test.err >&2
            cp /tmp/default.conf.prev "$conf"
            log "ERROR: new certificate rejected by nginx; still running with the previous one"
        fi
    done
) &

exec nginx -g 'daemon off;'
