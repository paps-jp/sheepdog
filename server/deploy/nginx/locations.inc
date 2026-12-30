# sheepdog proxy: what is passed to the app, and with which limits (server context).

# Ask Docker's DNS each time, so the proxy finds the app again after the app container is
# replaced by an update (a name resolved once at start would keep pointing at the old address).
resolver 127.0.0.11 valid=10s ipv6=off;
set $sd_app http://app:8099;

# ---- request size ----
# Forms and small JSON everywhere; /api/v1/alerts below is the one exception.
client_max_body_size   64k;
client_body_timeout    15s;
client_header_timeout  15s;
send_timeout           30s;
keepalive_timeout      65s;

# ---- headers to the app ----
proxy_http_version 1.1;
proxy_set_header Connection        "";
proxy_set_header Host              $host;
# Overwritten, never appended to: the app believes these, so a value a client sends must not survive.
proxy_set_header X-Real-IP         $remote_addr;
proxy_set_header X-Forwarded-For   $remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_connect_timeout 5s;
proxy_read_timeout    60s;
proxy_send_timeout    30s;

# ---- HSTS ----
# Set here so that answers nginx makes itself (429, 413, 502) carry it too; the app's own
# copy is dropped so the header is not sent twice. No "preload": that is hard to take back.
proxy_hide_header Strict-Transport-Security;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

location / {
    proxy_pass $sd_app;
}
location = /login {
    limit_req zone=sd_login burst=10 nodelay;
    proxy_pass $sd_app;
}
location = /signup {
    limit_req zone=sd_signup burst=5 nodelay;
    proxy_pass $sd_app;
}
location ^~ /invite/ {
    # accepting an invitation sets a password: the same limit as signing in
    limit_req zone=sd_login burst=10 nodelay;
    proxy_pass $sd_app;
}

# A personal setup link (/setup/<token>) and the installer it hands out: the token is a
# credential, so guessing is slowed down per address (the zone of the registration itself;
# sd_login counts POSTs only, and these are GETs).
location ^~ /setup/ {
    limit_req zone=sd_enroll burst=20 nodelay;
    proxy_pass $sd_app;
}
location = /api/v1/enroll {
    limit_req zone=sd_enroll burst=20 nodelay;
    proxy_pass $sd_app;
}
location ~ ^/api/v1/commands/[0-9]+/data$ {
    # What a PC found in its own record of the last days, when somebody asked at the console
    # (a "journal" command): at most 500 lines and 400 KB of them, so a body stays under 450 KB.
    client_max_body_size 1m;
    proxy_pass $sd_app;
}
location = /api/v1/alerts {
    # An agent cuts a batch at 200 alerts or once it passes 512 KB (one alert is at most 32 KB),
    # so a body stays under about 550 KB. To an agent 400 / 413 / 422 mean "the server will never
    # take this alert": it sends the batch again one alert at a time and drops what is refused
    # alone. Nothing temporary may answer with those codes (maintenance is 502/503, limits 429).
    client_max_body_size 2m;
    proxy_pass $sd_app;
}
