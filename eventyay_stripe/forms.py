import logging

from django import forms
from django.utils.translation import gettext_lazy as _

from .logging_utils import log_structured

logger = logging.getLogger(__name__)


class StripeKeyValidator:
    def __init__(self, prefix):
        assert len(prefix) > 0
        if isinstance(prefix, list):
            self._prefixes = prefix
        else:
            self._prefixes = [prefix]
            assert isinstance(prefix, str)

    def __call__(self, value):
        if not any(value.startswith(p) for p in self._prefixes):
            log_structured(
                logger,
                logging.WARNING,
                "stripe.config.key_validation_failed",
                outcome="invalid_stripe_key",
                expected_prefix=self._prefixes[0],
            )
            raise forms.ValidationError(
                _('The provided key "%(value)s" does not look valid. It should start with "%(prefix)s".'),
                code="invalid-stripe-key",
                params={
                    "value": value,
                    "prefix": self._prefixes[0],
                },
            )
