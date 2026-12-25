from pathlib import Path


def test_stripe_redirect_allowlists_session_keys():
    src = Path(__file__).resolve().parent.parent / "eventyay_stripe" / "views.py"
    text = src.read_text(encoding="utf-8")
    assert "ALLOWED_REDIRECT_SESSION_KEYS = frozenset()" in text
    assert "if k in ALLOWED_REDIRECT_SESSION_KEYS:" in text
