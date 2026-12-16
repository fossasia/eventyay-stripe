import logging

import stripe
from django.core.management.base import BaseCommand
from django_scopes import scopes_disabled
from eventyay.base.models import Event
from eventyay.base.settings import GlobalSettingsObject

from ...logging_utils import extract_safe_stripe_error, log_stripe_api_call, log_structured
from ...utils import stripe_object_to_dict

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Detect country for Stripe Connect accounts connected with eventyay (required for payment request buttons)"

    @scopes_disabled()
    def handle(self, *args, **options):
        cache = {}
        gs = GlobalSettingsObject()
        api_key = gs.settings.payment_stripe_connect_secret_key or gs.settings.payment_stripe_connect_test_secret_key
        if not api_key:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.command.fill_countries.skipped",
                reason="missing_connect_api_key",
            )
            self.stderr.write(self.style.ERROR("Stripe Connect is not set up!"))
            return

        for event in Event.objects.filter(plugins__icontains="eventyay_stripe"):
            uid = event.settings.payment_stripe_connect_user_id
            if uid and not event.settings.payment_stripe_merchant_country:
                if uid in cache:
                    event.settings.payment_stripe_merchant_country = cache[uid]
                else:
                    try:
                        with log_stripe_api_call(
                            logger,
                            "account.retrieve",
                            event_id=event.pk,
                            stripe_object_id=uid,
                        ):
                            account = stripe.Account.retrieve(uid, api_key=api_key)
                    except Exception as exc:
                        log_structured(
                            logger,
                            logging.ERROR,
                            "stripe.command.fill_countries.failed",
                            event_id=event.pk,
                            stripe_object_id=uid,
                            **extract_safe_stripe_error(exc),
                        )
                    else:
                        country = stripe_object_to_dict(account).get("country")
                        event.settings.payment_stripe_merchant_country = cache[uid] = country
