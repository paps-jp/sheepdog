# sheepdog proxy: settings shared by both ways of running it (http context).

server_tokens off;

# ---- how often one address may try ----
# Only POSTs count for the two forms: opening the page does not use up attempts.
map $request_method $sd_post_key {
    default "";
    POST    $binary_remote_addr;
}
# sign-in: 10 tries at once, then 10 a minute (the app also counts, 10 per 5 minutes)
limit_req_zone $sd_post_key        zone=sd_login:10m  rate=10r/m;
# creating a new organisation: 5 at once, then 5 a minute
limit_req_zone $sd_post_key        zone=sd_signup:10m rate=5r/m;
# registering a PC: 20 at once (a room of PCs set up together), then 12 a minute
limit_req_zone $binary_remote_addr zone=sd_enroll:10m rate=12r/m;
limit_req_status 429;
# nginx's own error line for a limited request quotes the whole request line, and an invitation
# link has its token there. The access log already shows every 429, so those lines are not
# written (info is below the level of the error log).
limit_req_log_level info;

# ---- access log ----
# Every PC asks for commands every 10 s and reports in every 60 s: about 10,000 requests a
# day each. Those are left out when they succeed, so the log holds what a person would look for.
map "$request_method $uri $status" $sd_loggable {
    default                                   1;
    "~^POST /api/v1/heartbeat 200$"           0;
    "~^GET /api/v1/commands/pending 200$"     0;
    "~^GET /healthz 200$"                     0;
}
# No query string and no request headers: registration codes and agent keys travel in the
# body or the Authorization header and never reach this log. loc= tells a sign-in that
# worked (303 to /) from one that did not (303 to /login).
# An invitation link carries its one-time token in the path (/invite/<token>): keep it out of the log.
# So does a personal setup link (/setup/<token>, the registration credential for one PC).
map $uri $sd_log_uri {
    default                  $uri;
    "~^/invite/"             "/invite/-";
    "~^/setup/[^/]+/installer$"  "/setup/-/installer";
    "~^/setup/"              "/setup/-";
}
# ... and out of the "redirected to" column: a refused form goes back to the same link.
map $sent_http_location $sd_log_loc {
    default       $sent_http_location;
    "~/invite/"   "/invite/-";
    "~/setup/"    "/setup/-";
}
log_format sheepdog '$remote_addr [$time_iso8601] "$request_method $sd_log_uri $server_protocol" '
                    '$status $body_bytes_sent rt=$request_time loc="$sd_log_loc" '
                    'ua="$http_user_agent"';

# ---- plain http seen by the proxy in front (tunnel and behind; X-Forwarded-Proto is absent otherwise) ----
map "$http_x_forwarded_proto:$uri" $sd_plain_http {
    default          0;
    "~^http:/api/"   2;   # an agent must not be redirected: it already sent its key in clear
    "~^http:"        1;
}

# ---- for the container health check ----
server {
    listen 127.0.0.1:8081;
    access_log off;
    location / { return 204; }
}
