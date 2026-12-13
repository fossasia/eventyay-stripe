import logging
from urllib.parse import urlsplit

import stripe
from django.conf import settings
from eventyay.base.services.tasks import EventTask
from eventyay.celery_app import app
from eventyay.multidomain.urlreverse import get_event_domain

from .logging_utils import extract_safe_stripe_error, log_stripe_api_call, log_structured
from .models import RegisteredApplePayDomain

logger = logging.getLogger(__name__)


def get_domain_for_event(event):
    domain = get_event_domain(event, fallback=True)
    if not domain:
        siteurlsplit = urlsplit(settings.SITE_URL)
        return siteurlsplit.hostname
    return domain


def get_stripe_account_key(prov):
    if prov.settings.connect_user_id:
        return prov.settings.connect_user_id
    else:
        return prov.settings.publishable_key


@app.task(base=EventTask, max_retries=5, default_retry_delay=1)
def stripe_verify_domain(event, domain):
    from .payment import StripeCreditCard

    log_structured(
        logger,
        logging.INFO,
        "stripe.task.verify_domain.started",
        event_id=event.pk,
        domain=domain,
    )
    prov = StripeCreditCard(event)
    account = get_stripe_account_key(prov)

    api_config = {
        "api_key": prov.settings.connect_secret_key or prov.settings.connect_test_secret_key
        if prov.settings.connect_client_id and prov.settings.connect_user_id
        else prov.settings.secret_key
    }

    if prov.settings.connect_client_id and prov.settings.connect_user_id:
        api_config["stripe_account"] = prov.settings.connect_user_id

    if RegisteredApplePayDomain.objects.filter(account=account, domain=domain).exists():
        log_structured(
            logger,
            logging.DEBUG,
            "stripe.task.verify_domain.skipped",
            event_id=event.pk,
            domain=domain,
            reason="already_verified",
        )
        return

    try:
        with log_stripe_api_call(logger, "apple_pay_domain.create", event_id=event.pk):
            resp = stripe.ApplePayDomain.create(domain_name=domain, **api_config)
    except stripe.error.StripeError as exc:
        log_structured(
            logger,
            logging.ERROR,
            "stripe.task.verify_domain.failed",
            event_id=event.pk,
            domain=domain,
            **extract_safe_stripe_error(exc),
        )
    else:
        log_structured(
            logger,
            logging.INFO,
            "stripe.task.verify_domain.succeeded",
            event_id=event.pk,
            domain=domain,
            livemode=bool(resp.livemode),
        )
        if resp.livemode:
            RegisteredApplePayDomain.objects.create(domain=domain, account=account)
