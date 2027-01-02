"""Runtime configuration, all overridable via environment variables."""
import os
import sys

from sqlalchemy.engine import make_url


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        sys.exit(f"FATAL: {name} must be a whole number, got {raw!r}")


class Settings:
    def __init__(self):
        self.is_prod = os.environ.get("SHEEPDOG_ENV", "dev") == "prod"

        # dev default: local SQLite. prod: mysql+pymysql://user@host/db?charset=utf8mb4
        self.db_url = os.environ.get("SHEEPDOG_DB_URL", "sqlite:///./sheepdog.db")
        # The password may be given on its own, so it needs no URL-escaping
        # (a password containing @ : / % would otherwise break the URL).
        db_password = os.environ.get("SHEEPDOG_DB_PASSWORD", "")
        if db_password:
            self.db_url = (
                make_url(self.db_url).set(password=db_password).render_as_string(hide_password=False)
            )

        # signs session cookies. MUST be set to a long random value in prod.
        self.secret_key = os.environ.get("SHEEPDOG_SECRET_KEY", "")
        # comma-separated allowed hosts for TrustedHostMiddleware ("*" = any, dev only)
        self.allowed_hosts = os.environ.get("SHEEPDOG_ALLOWED_HOSTS", "*").strip()
        # Secure (HTTPS-only) session cookie. Always on in prod: prod is served over https only.
        secure = os.environ.get("SHEEPDOG_SECURE_COOKIES", "1" if self.is_prod else "0")

        if self.is_prod:
            problems = []
            if not self.secret_key:
                problems.append("SHEEPDOG_SECRET_KEY must be set in prod")
            elif len(self.secret_key) < 32 or self.secret_key.lower().startswith("change-me"):
                problems.append("SHEEPDOG_SECRET_KEY must be a random value of 32+ characters, not the example")
            if self.allowed_hosts in ("", "*"):
                problems.append("SHEEPDOG_ALLOWED_HOSTS must name the public host name in prod")
            if secure != "1":
                problems.append("SHEEPDOG_SECURE_COOKIES cannot be turned off in prod (use SHEEPDOG_ENV=dev for http tests)")
            if problems:
                sys.exit("FATAL: " + "; ".join(problems))
        elif not self.secret_key:
            self.secret_key = "dev-insecure-key-do-not-use-in-production"

        self.secure_cookies = secure == "1"
        # "__Host-" makes the browser refuse the cookie unless it is Secure, host-only and Path=/,
        # so another site under the same parent domain cannot plant one. Needs https.
        self.session_cookie = "__Host-sheepdog" if self.secure_cookies else "session"
        self.session_hours = _int("SHEEPDOG_SESSION_HOURS", 12)

        self.enroll_ttl_hours = _int("SHEEPDOG_ENROLL_TTL_H", 168)  # 7d
        self.invite_ttl_hours = _int("SHEEPDOG_INVITE_TTL_H", 168)  # 7d
        self.max_alerts_per_post = _int("SHEEPDOG_MAX_ALERTS", 500)
        # personal setup links: how long one is good for, and how many mails a tenant may
        # have this server send per hour (anyone can sign up, so this is the spam limit)
        self.setup_link_ttl_hours = _int("SHEEPDOG_SETUP_LINK_TTL_H", 168)  # 7d
        self.setup_mail_per_hour = _int("SHEEPDOG_SETUP_MAIL_PER_HOUR", 20)
        # ...and to one address in a day, from all organizations together
        self.setup_mail_per_address_day = _int("SHEEPDOG_SETUP_MAIL_PER_ADDRESS_DAY", 3)

        # How many days rows are kept before tools/purge_old.py deletes them. 0 = keep forever.
        self.retain_alert_days = _int("SHEEPDOG_RETAIN_ALERT_DAYS", 0)
        self.retain_command_days = _int("SHEEPDOG_RETAIN_COMMAND_DAYS", 0)
        # lines a PC sent out of its own record when somebody asked for them ("Search records")
        self.retain_lookup_days = _int("SHEEPDOG_RETAIN_LOOKUP_DAYS", 30)

        # Address of this console as people reach it, e.g. https://console.example.org
        # Used for the links in notification mails. Behind a proxy the request's own
        # scheme/host cannot be trusted, so prod sends no link unless this is set.
        self.public_url = os.environ.get("SHEEPDOG_PUBLIC_URL", "").strip().rstrip("/")

        # The page about the source code, linked from the home page. Empty = the home page does not
        # speak of the source: set it only once that page can be opened by everybody.
        source = os.environ.get("SHEEPDOG_SOURCE_URL", "").strip()
        self.source_url = source if source.startswith("https://") else ""
        # The installer for who uses it without registering, linked from the home page. Empty = the
        # home page speaks of registering only: set it once that address gives a signed installer.
        download = os.environ.get("SHEEPDOG_DOWNLOAD_URL", "").strip()
        self.download_url = download if download.startswith("https://") else ""

        # The IndexNow key (letters and digits). When set, the site serves it at /<key>.txt so that
        # search engines can verify it, and tools/indexnow.py may tell them the open pages have changed.
        # Empty = the site does not take part in IndexNow. The key is not a secret (it is served openly).
        key = os.environ.get("SHEEPDOG_INDEXNOW_KEY", "").strip()
        self.indexnow_key = key if key.isalnum() else ""

        # --- mail to the tenant's contact when a high/critical alert arrives ---
        # Unset host or from-address = nothing is sent; the message goes to the log.
        self.smtp_host = os.environ.get("SHEEPDOG_SMTP_HOST", "").strip()
        self.smtp_port = int(os.environ.get("SHEEPDOG_SMTP_PORT", "0") or 0)   # 0 = by security
        self.smtp_user = os.environ.get("SHEEPDOG_SMTP_USER", "")
        self.smtp_password = os.environ.get("SHEEPDOG_SMTP_PASSWORD", "")
        self.smtp_from = os.environ.get("SHEEPDOG_SMTP_FROM", "").strip()
        # starttls (587) | ssl (465) | none (25, local relay only)
        self.smtp_security = os.environ.get("SHEEPDOG_SMTP_SECURITY", "starttls").strip().lower()
        # the same PC + the same rule within this many minutes goes into one mail
        self.notify_window_min = int(os.environ.get("SHEEPDOG_NOTIFY_WINDOW_MIN", "60"))
        # safety valve against a mail storm: at most this many mails per tenant per hour
        self.notify_max_per_hour = int(os.environ.get("SHEEPDOG_NOTIFY_MAX_PER_HOUR", "20"))

        # Folder holding the release zip offered on "パソコンを追加する" (see installer.py).
        # Empty = no download is offered; the page says the operator hands the installer over.
        self.installer_dir = os.environ.get("SHEEPDOG_INSTALLER_DIR", "").strip()

        # Shown to tenants as "ask the operator" (mailto). Empty = not shown.
        self.support_email = os.environ.get("SHEEPDOG_SUPPORT_EMAIL", "").strip()
        # 1 = 「問い合わせ」 is on the pages (app/support.py): say so only where somebody reads and answers.
        self.support_chat = os.environ.get("SHEEPDOG_SUPPORT_CHAT", "").strip() == "1"
        # where a card is posted when one comes (Microsoft Teams, app/support_hook.py): a secret. Empty = nowhere
        self.support_hook = os.environ.get("SHEEPDOG_SUPPORT_HOOK", "").strip()
        # the page where whoever runs this server answers: the button on that card
        self.support_desk_url = os.environ.get("SHEEPDOG_SUPPORT_DESK_URL", "").strip()
        # an answer comes within this many working days (said on that page)
        self.support_days = max(1, int(os.environ.get("SHEEPDOG_SUPPORT_DAYS", "") or 2))

        # --- a notice read by an AI (Claude), app/ai.py ---
        # Which organizations may use it without paying (a trial): "" = none (every reading costs
        # the operator money), "all", or their ids separated by commas. An organization that
        # pays for the plan (app/billing.py) may use it whatever this says. The key is not a setting of this program:
        # the Anthropic SDK reads ANTHROPIC_API_KEY from the environment of the server.
        self.ai_tenants = os.environ.get("SHEEPDOG_AI_TENANTS", "").strip().lower()
        # organizations that may put their own records back to the start, to try things out (app/reset.py)
        self.debug_tenants = os.environ.get("SHEEPDOG_DEBUG_TENANTS", "").strip().lower()
        # Which model reads: chosen for each notice by what is in it (ai.pick). The three it is
        # chosen among, from the cheapest to the most able:
        self.ai_model_light = os.environ.get("SHEEPDOG_AI_MODEL_LIGHT", "claude-haiku-5-5").strip()
        # The middle one is the most able model too: in a trial of 8 made-up
        # notices claude-sonnet-5-6 called one harmless that the other two wanted a person to check.
        self.ai_model_standard = os.environ.get("SHEEPDOG_AI_MODEL_STANDARD", "claude-opus-5-6").strip()
        self.ai_model_deep = os.environ.get("SHEEPDOG_AI_MODEL_DEEP", "claude-opus-5-6").strip()
        # ...or one model for everything, whatever is in it ("" = chosen by the content)
        self.ai_model = os.environ.get("SHEEPDOG_AI_MODEL", "").strip()
        # readings a month that come with the plan: this many for each PC, and at least ai_min
        self.ai_per_pc = _int("SHEEPDOG_AI_PER_PC", 10)
        self.ai_min = _int("SHEEPDOG_AI_MIN", 30)
        # the same content is not read again for this many days (the answer already there is shown)
        self.ai_cache_days = _int("SHEEPDOG_AI_CACHE_DAYS", 30)
        self.ai_timeout_s = _int("SHEEPDOG_AI_TIMEOUT_S", 120)

        # --- paying for the plan, through Stripe (app/billing.py) ---
        # Nothing is offered, and no page speaks of money, unless the first four are set.
        # The key is best a restricted one (rk_...): Checkout Sessions, Subscriptions and
        # Customer portal with Write, Prices with Read, the rest None.
        self.stripe_key = os.environ.get("SHEEPDOG_STRIPE_KEY", "").strip()
        # the signing secret (whsec_...) of the endpoint <public url>/stripe/webhook
        self.stripe_webhook_secret = os.environ.get("SHEEPDOG_STRIPE_WEBHOOK_SECRET", "").strip()
        # the Price of the plan: an amount a month for one PC (the amount itself is Stripe's)
        self.stripe_price_pc = os.environ.get("SHEEPDOG_STRIPE_PRICE_PC", "").strip()
        # the Price of one pack of readings bought on top (one payment); empty = none are sold
        self.stripe_price_points = os.environ.get("SHEEPDOG_STRIPE_PRICE_POINTS", "").strip()
        # readings in one pack (the amount is the Price's at Stripe, so the two have to be
        # changed together)
        self.points_per_pack = _int("SHEEPDOG_POINTS_PER_PACK", 100)
        # "" = the version the Stripe account is set to
        self.stripe_version = os.environ.get("SHEEPDOG_STRIPE_VERSION", "").strip()

        # Times are stored in UTC and shown in this offset (minutes). Japan: +540, no DST.
        self.tz_offset_min = int(os.environ.get("SHEEPDOG_TZ_OFFSET_MIN", "540"))


settings = Settings()
