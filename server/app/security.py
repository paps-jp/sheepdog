"""Password hashing (Argon2), token generation, and constant-time helpers."""
import unicodedata
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

_ph = PasswordHasher()
_NOBODYS = _ph.hash(secrets.token_urlsafe(32))      # checked when there is no such person


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(stored_hash: str, pw: str) -> bool:
    try:
        return _ph.verify(stored_hash, pw)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_login(stored_hash: str | None, pw: str) -> bool:
    """verify_password for somebody who may not exist (None): that takes as long as a wrong password,
    so the time of the answer does not say which addresses are registered."""
    return verify_password(stored_hash or _NOBODYS, pw) and bool(stored_hash)


def new_secret() -> str:
    """URL-safe random token for API keys / enrollment tokens."""
    return secrets.token_urlsafe(32)


# Enrollment code typed by hand during setup: 12 symbols shown as XXXX-XXXX-XXXX.
# No 0/O/1/I/L so it survives being read aloud or copied from paper (~59 bits).
_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_CODE_LEN = 12


def new_enroll_code() -> str:
    return "".join(secrets.choice(_CODE_ALPHABET) for _ in range(_CODE_LEN))


def new_setup_token() -> str:
    """The token of a personal setup link (never typed: ~128 bits, letters and digits only,
    so it survives a mail program's line wrapping and needs no escaping in a URL)."""
    return "".join(secrets.choice(_CODE_ALPHABET) for _ in range(26))


def format_enroll_code(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, len(code), 4))


def normalize_enroll_code(value: str) -> str | None:
    """Canonical form of a typed code (dashes/spaces/case ignored), or None if
    the value is not shaped like one (e.g. an older long enrollment token)."""
    # NFKC: a code typed with the Japanese IME on arrives as full-width letters and dashes
    value = unicodedata.normalize("NFKC", value)
    c = "".join(ch for ch in value.upper() if ch not in "- \t\u2010\u2011\u2012\u2013\u2014\u2015\u30fc\u2212")
    if len(c) == _CODE_LEN and all(ch in _CODE_ALPHABET for ch in c):
        return c
    return None


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_csrf() -> str:
    return secrets.token_urlsafe(24)


def csrf_ok(session_token: str, form_token: str) -> bool:
    return bool(session_token) and bool(form_token) and secrets.compare_digest(session_token, form_token)
