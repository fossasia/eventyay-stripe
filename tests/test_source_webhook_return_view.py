from pathlib import Path


def test_stripe_drops_source_webhooks_and_binds_return_view():
    src = Path(__file__).resolve().parent.parent / "eventyay_stripe" / "views.py"
    text = src.read_text(encoding="utf-8")
    assert 'elif obj_type == "source":' not in text
    assert 'and not self.payment.provider.startswith("stripe")' not in text
    assert 'expected_source_id = (self.payment.info_data or {}).get("id")' in text
    assert "source_id != expected_source_id" in text
