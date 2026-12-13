import logging
import re
import time
from contextlib import contextmanager

REDACTED = "[REDACTED]"
_MAX_FREE_TEXT_LEN = 512

_SENSITIVE_KEY_TOKENS = frozenset(
    {
        "access_token",
        "address",
        "api_key",
        "auth",
        "authorization",
        "bic",
        "billing_details",
        "body",
        "card",
        "city",
        "client_secret",
        "cookie",
        "cookies",
        "email",
        "exp_month",
        "exp_year",
        "fingerprint",
        "headers",
        "iban",
        "last4",
        "name",
        "password",
        "payload",
        "payment_method_details",
        "phone",
        "postal_code",
        "receipt_email",
        "refresh_token",
        "secret",
        "shipping",
        "signature",
        "street",
        "token",
        "webhook_secret",
        "zipcode",
    }
)

_STRIPE_SECRET_RE = re.compile(
    r"\b(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]+|whsec_[A-Za-z0-9_]+|[A-Za-z0-9]+_[A-Za-z0-9]+_secret_[A-Za-z0-9]+)\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower()
    if normalized in _SENSITIVE_KEY_TOKENS:
        return True
    if "name" in normalized.split("_"):
        return True
    return any(
        token in normalized
        for token in (
            "secret",
            "token",
            "password",
            "api_key",
            "email",
            "phone",
            "address",
            "card",
            "signature",
            "cookie",
            "authorization",
            "payload",
        )
    )


def _clean_control_chars(text: str) -> str:
    return _CONTROL_CHARS_RE.sub(" ", text)


def redact_text(value: str) -> str:
    """Redact Stripe secret keys, client secrets, and email addresses from free-form text."""
    text = value if isinstance(value, str) else str(value)
    bounded = text[: _MAX_FREE_TEXT_LEN + 256]
    cleaned = _clean_control_chars(bounded)
    redacted = _STRIPE_SECRET_RE.sub("[REDACTED_KEY]", cleaned)
    if "@" in redacted:
        redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    if len(text) <= _MAX_FREE_TEXT_LEN and len(redacted) <= _MAX_FREE_TEXT_LEN:
        return redacted
    if len(redacted) > _MAX_FREE_TEXT_LEN:
        cut = redacted[:_MAX_FREE_TEXT_LEN]
        # Drop any partial trailing token split by truncation so no email/secret fragment survives.
        if not redacted[_MAX_FREE_TEXT_LEN].isspace():
            cut = cut.rsplit(None, 1)[0] if any(ch.isspace() for ch in cut) else ""
        return f"{cut}..." if cut else "..."
    return f"{redacted}..."


def _sanitize_value(value: object) -> object:
    if isinstance(value, dict):
        return sanitize_log_fields({str(k): v for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, (bool, int, float)):
        return value
    return redact_text(str(value))


def sanitize_log_fields(fields: dict[str, object]) -> dict[str, object]:
    """Return a copy of log fields with sensitive keys and PII patterns redacted."""
    sanitized: dict[str, object] = {}
    for key, value in fields.items():
        if value is None:
            continue
        if _is_sensitive_key(key):
            sanitized[key] = REDACTED
        else:
            sanitized[key] = _sanitize_value(value)
    return sanitized


def _format_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = _clean_control_chars(str(value))
    if not text or any(ch.isspace() or ch in ("=", '"', "\\") for ch in text):
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return text


def format_structured_message(event: str, fields: dict[str, object]) -> str:
    """Format an event name and sanitized fields as a single-line key=value log message."""
    if not fields:
        return event
    parts = [f"{key}={_format_value(value)}" for key, value in fields.items()]
    return f"{event} {' '.join(parts)}"


def log_structured(logger: logging.Logger, level: int, event: str, **fields: object) -> None:
    """Emit a structured, privacy-safe log record."""
    safe_fields = sanitize_log_fields(fields)
    message = format_structured_message(event, safe_fields)
    logger.log(level, message, extra={"structured_event": event, "structured_fields": safe_fields})


def extract_safe_stripe_error(err: Exception) -> dict[str, object]:
    """Extract non-sensitive diagnostic fields from a Stripe or general exception."""
    info: dict[str, object] = {
        "error_type": type(err).__name__,
    }
    http_status = getattr(err, "http_status", None)
    if http_status is not None:
        info["http_status"] = http_status

    request_id = getattr(err, "request_id", None)
    if request_id:
        info["stripe_request_id"] = request_id

    code = getattr(err, "code", None)
    param = getattr(err, "param", None)
    decline_code = None

    json_body = getattr(err, "json_body", None)
    if isinstance(json_body, dict):
        err_body = json_body.get("error")
        if isinstance(err_body, dict):
            code = code or err_body.get("code")
            param = param or err_body.get("param")
            decline_code = err_body.get("decline_code")

    if code:
        info["error_code"] = code
    if param:
        info["error_param"] = param
    if decline_code:
        info["decline_code"] = decline_code
    return info


@contextmanager
def log_stripe_api_call(
    logger: logging.Logger,
    operation: str,
    *,
    retries: int | None = None,
    **context_fields: object,
):
    """Log duration, optional caller retry count, and outcome of an outbound Stripe API call."""
    start = time.monotonic()
    retry_fields = {"retries": retries} if retries is not None else {}
    try:
        yield
    except Exception as exc:
        duration_ms = round((time.monotonic() - start) * 1000, 2)
        error_fields = extract_safe_stripe_error(exc)
        merged_fields = {**context_fields, **retry_fields, **error_fields}
        log_structured(
            logger,
            logging.ERROR,
            "stripe.api.call",
            operation=operation,
            status="error",
            duration_ms=duration_ms,
            **merged_fields,
        )
        raise
    else:
        duration_ms = round((time.monotonic() - start) * 1000, 2)
        merged_fields = {**context_fields, **retry_fields}
        log_structured(
            logger,
            logging.INFO,
            "stripe.api.call",
            operation=operation,
            status="ok",
            duration_ms=duration_ms,
            **merged_fields,
        )
