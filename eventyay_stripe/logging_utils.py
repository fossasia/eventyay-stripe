import logging
import re
import time
from contextlib import contextmanager

REDACTED = "[REDACTED]"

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

_STRIPE_SECRET_RE = re.compile(r"\b(?:sk|rk|whsec)_(?:live|test)_[A-Za-z0-9]+\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower()
    if normalized in _SENSITIVE_KEY_TOKENS:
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


def redact_text(value: str) -> str:
    """Redact Stripe secret keys and email addresses from free-form text."""
    if not isinstance(value, str):
        return str(value)
    redacted = _STRIPE_SECRET_RE.sub("[REDACTED_KEY]", value)
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    return redacted


def sanitize_log_fields(fields: dict[str, object]) -> dict[str, object]:
    """Return a copy of log fields with sensitive keys and PII patterns redacted."""
    sanitized: dict[str, object] = {}
    for key, value in fields.items():
        if value is None:
            continue
        if _is_sensitive_key(key):
            sanitized[key] = REDACTED
        elif isinstance(value, str):
            sanitized[key] = redact_text(value)
        elif isinstance(value, (bool, int, float)):
            sanitized[key] = value
        else:
            sanitized[key] = redact_text(str(value))
    return sanitized


def _format_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value).replace("\n", " ").replace("\r", " ")
    if not text or any(ch.isspace() or ch == "=" or ch == '"' for ch in text):
        escaped = text.replace('"', '\\"')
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
    **context_fields: object,
):
    """Log duration and outcome of an outbound Stripe API call without request/response bodies."""
    start = time.monotonic()
    try:
        yield
    except Exception as exc:
        duration_ms = round((time.monotonic() - start) * 1000, 2)
        error_fields = extract_safe_stripe_error(exc)
        log_structured(
            logger,
            logging.ERROR,
            "stripe.api.call",
            operation=operation,
            status="error",
            duration_ms=duration_ms,
            **context_fields,
            **error_fields,
        )
        raise
    else:
        duration_ms = round((time.monotonic() - start) * 1000, 2)
        log_structured(
            logger,
            logging.INFO,
            "stripe.api.call",
            operation=operation,
            status="ok",
            duration_ms=duration_ms,
            **context_fields,
        )
