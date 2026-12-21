import hmac
import re
import secrets
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Thread-safe-enough single-process sliding-window rate limiter per client IP."""

    def __init__(self):
        self._hits = defaultdict(deque)

    def clear(self):
        self._hits.clear()

    def is_allowed(self, key, limit, window_seconds=60):
        now = time.monotonic()
        bucket = self._hits[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            retry_after = max(1, int(window_seconds - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0


def generate_csrf_token(session_obj):
    token = session_obj.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session_obj["_csrf_token"] = token
    return token


def verify_csrf_token(session_obj, submitted_token):
    expected = session_obj.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(str(expected), str(submitted_token))


def validate_file_magic(file_bytes, ext):
    """Verify file header magic bytes match the allowed extension to prevent disguised executables."""
    if not file_bytes:
        return False, "Empty file."
    if ext == ".pdf":
        if not file_bytes.lstrip().startswith(b"%PDF-"):
            return False, "Invalid PDF signature."
    elif ext == ".png":
        if not file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return False, "Invalid PNG signature."
    elif ext in {".jpg", ".jpeg"}:
        if not file_bytes.startswith(b"\xff\xd8\xff"):
            return False, "Invalid JPEG signature."
    elif ext == ".webp":
        if not (len(file_bytes) >= 12 and file_bytes[:4] == b"RIFF" and file_bytes[8:12] == b"WEBP"):
            return False, "Invalid WEBP signature."
    elif ext in {".txt", ".eml"}:
        if b"\x00" in file_bytes[:1024] or file_bytes.startswith((b"MZ", b"\x7fELF")):
            return False, "Binary or executable content is not allowed in text uploads."
    else:
        return False, "Unsupported file type."
    return True, ""


def redact_sensitive_secrets(text):
    """Strip OTPs, PINs, CVVs, passwords, and payment card numbers before persistence."""
    if not text:
        return text

    # Mask 13-19 digit card-like sequences (with optional spaces or hyphens)
    redacted = re.sub(
        r"\b(?:\d[ -]*?){13,19}\b",
        "[REDACTED-CARD]",
        text,
    )
    # Mask 4-8 digit secrets immediately following OTP/PIN/CVV/password/MPIN keywords
    redacted = re.sub(
        r"(?i)\b(otp|upi\s*pin|mpin|pin|cvv|password|passcode)\b(\s*(?:is|:|=|-)?\s*)([A-Za-z0-9@#$%!*-]{3,16})",
        r"\1\2[REDACTED-SECRET]",
        redacted,
    )
    return redacted
