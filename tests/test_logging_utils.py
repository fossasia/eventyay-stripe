import logging

import pytest

from eventyay_stripe.logging_utils import (
    REDACTED,
    extract_safe_stripe_error,
    log_stripe_api_call,
    log_structured,
    redact_text,
    sanitize_log_fields,
)


def test_redact_text_masks_keys_and_emails_but_keeps_opaque_ids():
    text = (
        "Failed for alice@example.com with key sk_live_abc123XYZ, "
        "rk_test_999aaa, whsec_test_secret123 on pi_12345 and ch_67890"
    )
    redacted = redact_text(text)
    assert "alice@example.com" not in redacted
    assert "sk_live_abc123XYZ" not in redacted
    assert "rk_test_999aaa" not in redacted
    assert "whsec_test_secret123" not in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_KEY]" in redacted
    assert "pi_12345" in redacted
    assert "ch_67890" in redacted


def test_sanitize_log_fields_redacts_sensitive_keys_and_drops_none():
    fields = sanitize_log_fields(
        {
            "event_id": 42,
            "order_code": "ABC12",
            "email": "buyer@example.org",
            "client_secret": "pi_123_secret_456",
            "refresh_token": "rt_secret",
            "billing_details": {"name": "Jane Doe"},
            "note": "Contact user@example.org",
            "optional_missing": None,
            "livemode": False,
        }
    )
    assert fields["event_id"] == 42
    assert fields["order_code"] == "ABC12"
    assert fields["livemode"] is False
    assert fields["email"] == REDACTED
    assert fields["client_secret"] == REDACTED
    assert fields["refresh_token"] == REDACTED
    assert fields["billing_details"] == REDACTED
    assert "user@example.org" not in fields["note"]
    assert "optional_missing" not in fields


def test_log_structured_emits_formatted_message_and_extra(caplog):
    test_logger = logging.getLogger("eventyay_stripe.test.structured")
    with caplog.at_level(logging.INFO, logger=test_logger.name):
        log_structured(
            test_logger,
            logging.INFO,
            "stripe.webhook.received",
            event_id=7,
            stripe_event_id="evt_123",
            stripe_event_type="charge.succeeded",
            email="secret@example.com",
        )

    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert "stripe.webhook.received" in record.message
    assert "event_id=7" in record.message
    assert "stripe_event_id=evt_123" in record.message
    assert "email=[REDACTED]" in record.message
    assert "secret@example.com" not in record.message
    assert record.structured_event == "stripe.webhook.received"
    assert record.structured_fields["email"] == REDACTED


def test_extract_safe_stripe_error_excludes_nested_payloads():
    class FakeStripeError(Exception):
        http_status = 402
        request_id = "req_abc123"
        code = "card_declined"
        param = "source"
        json_body = {
            "error": {
                "code": "card_declined",
                "decline_code": "insufficient_funds",
                "message": "Your card has insufficient funds.",
                "payment_intent": {
                    "id": "pi_123",
                    "client_secret": "pi_123_secret_xyz",
                    "receipt_email": "jane@example.com",
                },
            }
        }

    info = extract_safe_stripe_error(FakeStripeError("raw error"))
    assert info == {
        "error_type": "FakeStripeError",
        "http_status": 402,
        "stripe_request_id": "req_abc123",
        "error_code": "card_declined",
        "error_param": "source",
        "decline_code": "insufficient_funds",
    }
    assert "pi_123_secret_xyz" not in str(info)
    assert "jane@example.com" not in str(info)


def test_log_stripe_api_call_logs_success_and_error(caplog):
    test_logger = logging.getLogger("eventyay_stripe.test.api")
    with caplog.at_level(logging.INFO, logger=test_logger.name):
        with log_stripe_api_call(test_logger, "payment_intent.create", event_id=10, order_code="ORD1"):
            pass

        class BoomError(Exception):
            http_status = 500
            request_id = "req_fail"

        with pytest.raises(BoomError):
            with log_stripe_api_call(test_logger, "refund.create", event_id=10, order_code="ORD1"):
                raise BoomError("boom")

    assert len(caplog.records) == 2
    ok_record, err_record = caplog.records
    assert "stripe.api.call" in ok_record.message
    assert "operation=payment_intent.create" in ok_record.message
    assert "status=ok" in ok_record.message
    assert "duration_ms=" in ok_record.message

    assert "operation=refund.create" in err_record.message
    assert "status=error" in err_record.message
    assert "error_type=BoomError" in err_record.message
    assert "http_status=500" in err_record.message
    assert "stripe_request_id=req_fail" in err_record.message
