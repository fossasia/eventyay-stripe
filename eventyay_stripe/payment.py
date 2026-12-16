import hashlib
import json
import logging
import re
import urllib.parse
from collections import OrderedDict
from decimal import Decimal
from urllib.parse import urlencode

import stripe
from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.gis.geoip2 import GeoIP2
from django.core import signing
from django.db import transaction
from django.http import HttpRequest
from django.template.loader import get_template
from django.urls import reverse
from django.utils.crypto import get_random_string
from django.utils.safestring import mark_safe
from django.utils.timezone import now
from django.utils.translation import gettext, pgettext
from django.utils.translation import gettext_lazy as _
from django_countries.fields import Country
from eventyay.base.forms.questions import guess_country
from eventyay.base.models import (
    Event,
    InvoiceAddress,
    Order,
    OrderPayment,
    OrderRefund,
    Quota,
)
from eventyay.base.payment import BasePaymentProvider, PaymentException
from eventyay.base.plugins import get_all_plugins
from eventyay.base.services.mail import SendMailException
from eventyay.base.settings import SettingsSandbox
from eventyay.helpers.countries import CachedCountries
from eventyay.helpers.http import get_client_ip
from eventyay.helpers.urls import build_absolute_uri as build_global_uri
from eventyay.multidomain.urlreverse import build_absolute_uri
from eventyay.presale.views.cart import cart_session
from geoip2.errors import AddressNotFoundError
from pydantic import ValidationError

from . import __version__
from .logging_utils import extract_safe_stripe_error, log_stripe_api_call, log_structured
from .models import ReferencedStripeObject, RegisteredApplePayDomain
from .tasks import get_stripe_account_key, stripe_verify_domain
from .utils import (
    shredded_stripe_payment_info,
    shredded_stripe_webhook_object,
    stripe_int_to_decimal,
    stripe_object_to_dict,
)
from .validation_models import (
    LatestCharge,
    PaymentInfoData,
    PaymentMethodDetails,
    Source,
)

logger = logging.getLogger(__name__)

# Stripe API 2026-09-30 (endive) rejects ``payment_method_types`` on PaymentIntent
# create/update/confirm (HTTP 400 ``payment_method_types_no_longer_supported``).
PAYMENT_METHOD_TYPES_REMOVED_IN_API_VERSION = "2026-09-30"


def payment_method_types_params(method):
    """Return the ``payment_method_types`` argument for PaymentIntent creation.

    Older API versions need it to restrict the intent to ``method``. Newer ones
    reject it; there the supplied ``payment_method`` already pins the type.
    """
    version = stripe.api_version or getattr(
        getattr(getattr(stripe, "_api_version", None), "_ApiVersion", None),
        "CURRENT",
        "",
    )
    if version and version[:10] >= PAYMENT_METHOD_TYPES_REMOVED_IN_API_VERSION:
        return {}
    return {"payment_method_types": [method]}


def _uses_stripe_connect(event_settings) -> bool:
    return bool(event_settings.connect_client_id and event_settings.connect_user_id)


def _requested_stripe_testmode(event: Event, event_settings) -> bool:
    return bool(event_settings.get("endpoint", "live") == "test" or event.testmode)


def _stripe_live_publishable_key(event_settings) -> str:
    if _uses_stripe_connect(event_settings):
        return event_settings.connect_publishable_key or event_settings.publishable_key or ""
    return event_settings.publishable_key or ""


def _stripe_test_publishable_key(event_settings) -> str:
    if _uses_stripe_connect(event_settings):
        return event_settings.connect_test_publishable_key or event_settings.publishable_test_key or ""
    return event_settings.publishable_test_key or ""


def _stripe_checkout_publishable_key(event: Event, event_settings) -> str:
    if _requested_stripe_testmode(event, event_settings):
        test_key = _stripe_test_publishable_key(event_settings)
        if test_key:
            return test_key
    return _stripe_live_publishable_key(event_settings)


def _stripe_provider_testmode(event: Event, event_settings) -> bool:
    if _uses_stripe_connect(event_settings):
        return _requested_stripe_testmode(event, event_settings)
    return bool(event_settings.secret_key and "_test_" in event_settings.secret_key)


class StripeSettingsHolder(BasePaymentProvider):
    """Manage Stripe provider settings"""

    identifier = "stripe_settings"
    verbose_name = _("Stripe")
    is_enabled = False
    is_meta = True

    def __init__(self, event: Event):
        super().__init__(event)
        self.settings = SettingsSandbox("payment", "stripe", event)

    @property
    def checkout_publishable_key(self) -> str:
        return _stripe_checkout_publishable_key(self.event, self.settings)

    @property
    def checkout_connected_account_id(self) -> str:
        if _uses_stripe_connect(self.settings):
            return self.settings.connect_user_id or ""
        return ""

    def get_connect_url(self, request):
        """
        Authorize Stripe account and redirect to Stripe
        Refer: https://docs.stripe.com/connect/oauth-reference
        https://github.com/stripe/stripe-python/blob/master/examples/oauth.py
        """
        request.session["payment_stripe_oauth_event"] = request.event.pk
        if "payment_stripe_oauth_token" not in request.session:
            request.session["payment_stripe_oauth_token"] = get_random_string(32)
        country = str(guess_country(request.event) or "")
        kwargs = {
            "client_id": self.settings.connect_client_id,
            "response_type": "code",
            "scope": "read_write",
            "state": request.session["payment_stripe_oauth_token"],
            "redirect_uri": build_global_uri("plugins:eventyay_stripe:oauth.return"),
        }
        if country:
            kwargs["stripe_user"] = {"country": country}

        authorize_url = stripe.OAuth.authorize_url(**kwargs)
        log_structured(
            logger,
            logging.INFO,
            "stripe.oauth.authorize_url_generated",
            event_id=self.event.pk,
        )
        return authorize_url

    def settings_content_render(self, request):
        has_secret = bool(self.settings.connect_secret_key or self.settings.connect_test_secret_key)
        log_structured(
            logger,
            logging.DEBUG,
            "stripe.config.loaded",
            event_id=self.event.pk,
            uses_connect=_uses_stripe_connect(self.settings),
            testmode=_stripe_provider_testmode(self.event, self.settings),
            enabled=self.settings.get("_enabled", as_type=bool),
            connect_configured=bool(self.settings.connect_client_id and has_secret),
        )

        if not self.settings.connect_client_id or not has_secret:
            # Global Stripe Connect credentials not configured by administrator
            return ("<div class='alert alert-warning'>{}</div>").format(
                _(
                    "Stripe Connect is not yet configured. Please ask your administrator to set up "
                    "the Stripe Connect credentials (Client ID and Secret Key) in the global settings "
                    "before you can connect your Stripe account."
                )
            )

        # Global credentials are present — use Stripe Connect OAuth
        if not self.settings.connect_user_id:
            return (
                "<p>{}</p><a href='{}' class='btn btn-primary btn-lg'><span class='fa fa-lock'></span> {}</a>"
            ).format(
                _(
                    "To accept payments via Stripe, you will need an account at Stripe. By clicking on the "
                    "following button, you can either create a new Stripe account or connect eventyay to an "
                    "existing one."
                ),
                self.get_connect_url(request),
                _("Connect with Stripe"),
            )

        # Already connected — show account info and disconnect button
        from django.utils.html import escape

        account_name = escape(self.settings.connect_user_name or self.settings.connect_user_id)
        return (
            "<div class='alert alert-success'>"
            "<span class='fa fa-check-circle'></span> {connected_msg}"
            "</div>"
            "<button formaction='{disconnect_url}' class='btn btn-danger'>"
            "<span class='fa fa-unlink'></span> {disconnect_label}"
            "</button>"
        ).format(
            connected_msg=_(
                "Connected as <strong>{account}</strong>. Your Stripe account is linked to eventyay."
            ).format(account=account_name),
            disconnect_url=reverse(
                "plugins:eventyay_stripe:oauth.disconnect",
                kwargs={
                    "organizer": self.event.organizer.slug,
                    "event": self.event.slug,
                },
            ),
            disconnect_label=_("Disconnect from Stripe"),
        )

    @property
    def settings_form_fields(self):
        if "eventyay_resellers" in [p.module for p in get_all_plugins()]:
            moto_settings = [
                (
                    "reseller_moto",
                    forms.BooleanField(
                        label=_("Enable MOTO payments for resellers"),
                        help_text=(
                            _("Gated feature (needs to be enabled for your account by Stripe support first)")
                            + '<div class="alert alert-danger">%s</div>'
                            % _(
                                "We can flag the credit card transaction you make through the reseller interface as "
                                "MOTO (Mail Order / Telephone Order), which will exempt them from Strong Customer "
                                "Authentication (SCA) requirements. However: By enabling this feature, you will need to "
                                "fill out yearly PCI-DSS self-assessment forms like the 40 page SAQ D. Please "
                                "consult the %s for further information on this subject."
                                % '<a href="https://stripe.com/docs/security">{}</a>'.format(
                                    _("Stripe Integration security guide")
                                )
                            )
                        ),
                        required=False,
                    ),
                )
            ]
        else:
            moto_settings = []
        if getattr(self, "event", None):
            has_secret = bool(self.settings.connect_secret_key or self.settings.connect_test_secret_key)
        else:
            # Fallback if no event available (which shouldn't happen for event settings)
            has_secret = bool(self.settings.connect_secret_key or self.settings.connect_test_secret_key)

        if not self.settings.connect_client_id or not has_secret:
            # Global Stripe Connect not configured — no fields to show
            return {}

        if self.settings.connect_user_id:
            # Connected via Stripe Connect OAuth — show read-only account info and mode selector
            choices = []
            if self.settings.connect_secret_key:
                choices.append(("live", pgettext("stripe", "Live")))
            if self.settings.connect_test_secret_key:
                choices.append(("test", pgettext("stripe", "Testing")))

            fields = [
                (
                    "connect_user_name",
                    forms.CharField(label=_("Stripe account"), disabled=True),
                ),
                (
                    "connect_user_id",
                    forms.CharField(label=_("Stripe user id"), disabled=True),
                ),
                (
                    "endpoint",
                    forms.ChoiceField(
                        label=_("Endpoint"),
                        initial="live" if self.settings.connect_secret_key else "test",
                        choices=tuple(choices),
                        help_text=_(
                            "If your event is in test mode, we will always use Stripe's test API, "
                            "regardless of this setting."
                        ),
                    ),
                ),
            ]
        else:
            # Not yet connected — no fields until OAuth is completed
            return {}

        d = OrderedDict(
            fields
            + [
                (
                    "method_card",
                    forms.BooleanField(
                        label=_("Credit card payments"),
                        required=False,
                    ),
                ),
                (
                    "method_ideal",
                    forms.BooleanField(
                        label=_("iDEAL"),
                        disabled=self.event.currency != "EUR",
                        help_text=_("Needs to be enabled in your Stripe account first."),
                        required=False,
                    ),
                ),
                (
                    "method_alipay",
                    forms.BooleanField(
                        label=_("Alipay"),
                        disabled=self.event.currency
                        not in ("EUR", "AUD", "CAD", "GBP", "HKD", "JPY", "NZD", "SGD", "USD"),
                        help_text=_("Needs to be enabled in your Stripe account first."),
                        required=False,
                    ),
                ),
                (
                    "method_bancontact",
                    forms.BooleanField(
                        label=_("Bancontact"),
                        disabled=self.event.currency != "EUR",
                        help_text=_("Needs to be enabled in your Stripe account first."),
                        required=False,
                    ),
                ),
                (
                    "method_sofort",
                    forms.BooleanField(
                        label=_("SOFORT"),
                        disabled=self.event.currency != "EUR",
                        help_text=(
                            _("Needs to be enabled in your Stripe account first.")
                            + '<div class="alert alert-warning">%s</div>'
                            % _(
                                "Despite the name, Sofort payments via Stripe are <strong>not</strong> processed "
                                "instantly but might take up to <strong>14 days</strong> to be confirmed in some cases. "
                                "Please only activate this payment method if your payment term allows for this lag."
                            )
                        ),
                        required=False,
                    ),
                ),
                (
                    "method_eps",
                    forms.BooleanField(
                        label=_("EPS"),
                        disabled=self.event.currency != "EUR",
                        help_text=_("Needs to be enabled in your Stripe account first."),
                        required=False,
                    ),
                ),
                (
                    "method_multibanco",
                    forms.BooleanField(
                        label=_("Multibanco"),
                        disabled=self.event.currency != "EUR",
                        help_text=_("Needs to be enabled in your Stripe account first."),
                        required=False,
                    ),
                ),
                (
                    "method_przelewy24",
                    forms.BooleanField(
                        label=_("Przelewy24"),
                        disabled=self.event.currency not in ["EUR", "PLN"],
                        help_text=_("Needs to be enabled in your Stripe account first."),
                        required=False,
                    ),
                ),
                (
                    "method_wechatpay",
                    forms.BooleanField(
                        label=_("WeChat Pay"),
                        disabled=self.event.currency not in ["AUD", "CAD", "EUR", "GBP", "HKD", "JPY", "SGD", "USD"],
                        help_text=_("Needs to be enabled in your Stripe account first."),
                        required=False,
                    ),
                ),
                (
                    "method_mobilepay",
                    forms.BooleanField(
                        label=_("MobilePay"),
                        disabled=self.event.currency not in ["DKK", "EUR", "NOK", "SEK"],
                        help_text=_(
                            "Some payment methods might need to be enabled in the settings of your Stripe account "
                            "before they work properly."
                        ),
                        required=False,
                    ),
                ),
                (
                    "method_revolut_pay",
                    forms.BooleanField(
                        label="Revolut Pay",
                        disabled=self.event.currency not in ["EUR", "GBP"],
                        help_text=_(
                            "Revolut Pay method might need to be enabled in the settings of your Stripe account "
                            "before they work properly. Revolut Pay payments must be in currencies supported in your country."
                        ),
                        required=False,
                    ),
                ),
                (
                    "method_swish",
                    forms.BooleanField(
                        label=_("Swish"),
                        disabled=self.event.currency != "SEK",
                        help_text=_(
                            "Swish method might need to be enabled in the settings of your Stripe account "
                            "before they work properly."
                        ),
                        required=False,
                    ),
                ),
                (
                    "method_twint",
                    forms.BooleanField(
                        label="TWINT",
                        disabled=self.event.currency != "CHF",
                        help_text=_(
                            "Some payment methods might need to be enabled in the settings of your Stripe account "
                            "before they work properly."
                        ),
                        required=False,
                    ),
                ),
                (
                    "method_affirm",
                    forms.BooleanField(
                        label=_("Affirm"),
                        disabled=self.event.currency not in ["USD", "CAD"],
                        help_text=" ".join(
                            [
                                str(
                                    _(
                                        "Some payment methods might need to be enabled in the settings of your Stripe account "
                                        "before they work properly."
                                    )
                                ),
                                str(_("Only available for payments between $50 and $30,000.")),
                            ]
                        ),
                        required=False,
                    ),
                ),
                (
                    "method_klarna",
                    forms.BooleanField(
                        label=_("Klarna"),
                        disabled=self.event.currency
                        not in ["AUD", "CAD", "CHF", "CZK", "DKK", "EUR", "GBP", "NOK", "NZD", "PLN", "SEK", "USD"],
                        help_text=" ".join(
                            [
                                str(
                                    _(
                                        "Some payment methods might need to be enabled in the settings of your Stripe account "
                                        "before they work properly."
                                    )
                                ),
                                str(
                                    _(
                                        "Klarna and Stripe will decide which of the payment methods offered by Klarna are "
                                        "available to the user."
                                    )
                                ),
                                str(
                                    _(
                                        "Klarna's terms of services do not allow it to be used by charities or political "
                                        "organizations."
                                    )
                                ),
                            ]
                        ),
                        required=False,
                    ),
                ),
                (
                    "method_sepa_debit",
                    forms.BooleanField(
                        label=_("SEPA Direct Debit"),
                        disabled=self.event.currency != "EUR",
                        help_text=(
                            _(
                                "Some payment methods might need to be enabled in the settings of your Stripe account "
                                "before work properly."
                            )
                            + '<div class="alert alert-warning">%s</div>'
                            % _(
                                "SEPA Direct Debit payments via Stripe are <strong>not</strong> processed "
                                "instantly but might take up to <strong>14 days</strong> to be confirmed in some cases. "
                                "Please only activate this payment method if your payment term allows for this lag."
                            )
                        ),
                        required=False,
                    ),
                ),
                (
                    "sepa_creditor_name",
                    forms.CharField(
                        label=_("SEPA Creditor Mandate Name"),
                        disabled=self.event.currency != "EUR",
                        help_text=_(
                            "Please provide your SEPA Creditor Mandate Name, that will be displayed to the user."
                        ),
                        required=False,
                        widget=forms.TextInput(
                            attrs={
                                "data-display-dependency": "#id_payment_stripe_method_sepa_debit",
                                "data-required-if": "#id_payment_stripe_method_sepa_debit",
                            }
                        ),
                    ),
                ),
            ]
            + list(super().settings_form_fields.items())
            + moto_settings
        )
        d.move_to_end("_enabled", last=False)
        return d


class StripeErrorHandlerMixin:
    def handle_card_error(self, e, payment):
        err = e.json_body["error"] if e.json_body else {"message": str(e)}
        log_structured(
            logger,
            logging.WARNING,
            "stripe.payment.card_error",
            event_id=payment.order.event_id,
            order_code=payment.order.code,
            payment_id=payment.pk,
            **extract_safe_stripe_error(e),
        )
        payment.fail(info={"error": True, "message": err["message"]})
        raise PaymentException(_("Stripe reported an error: %s") % err["message"])

    def handle_stripe_error(self, e, payment):
        err = e.json_body.get("error", {"message": str(e)}) if e.json_body else {"message": str(e)}
        log_structured(
            logger,
            logging.ERROR,
            "stripe.payment.stripe_error",
            event_id=payment.order.event_id,
            order_code=payment.order.code,
            payment_id=payment.pk,
            **extract_safe_stripe_error(e),
        )
        if err.get("code") != "idempotency_key_in_use":
            payment.fail(info={"error": True, "message": err["message"]})
            raise PaymentException(
                _(
                    "We had trouble communicating with Stripe. "
                    "Please try again and get in touch with us if this problem persists."
                )
            )


class PaymentIntentFactory:
    def _get_amount(self, event, payment):
        places = settings.CURRENCY_PLACES.get(event.currency, 2)
        return int((payment.amount) * 10**places)

    def create_payment_intent(
        self, payment, event, payment_method_id, method, confirmation_method, idempotency_key_seed, kwargs
    ):
        base_params = {
            "amount": self._get_amount(event, payment),
            "currency": event.currency.lower(),
            "payment_method": payment_method_id,
            **payment_method_types_params(method),
            "confirmation_method": confirmation_method,
            "confirm": True,
            "description": f"{event.slug.upper()}-{payment.order.code}",
            "metadata": {
                "order": str(payment.order.id),
                "event": event.id,
                "code": payment.order.code,
            },
            "idempotency_key": f"{event.id}{payment.order.code}{idempotency_key_seed}",
            "return_url": build_absolute_uri(
                event,
                "plugins:eventyay_stripe:sca.return",
                kwargs={
                    "order": payment.order.code,
                    "payment": payment.pk,
                    "hash": payment.order.tagged_secret("plugins:eventyay_stripe"),
                },
            ),
            "expand": ["latest_charge"],
        }
        try:
            if hasattr(payment.order, "invoice_address") and payment.order.invoice_address:
                ia = payment.order.invoice_address
                base_params["shipping"] = {
                    "name": ia.name or payment.order.email or "Customer",
                    "address": {
                        "line1": ia.street or "N/A",
                        "city": ia.city or "N/A",
                        "postal_code": ia.zipcode or "00000",
                        "country": getattr(ia.country, "code", str(ia.country)) or "IN",
                    },
                }
        except Exception as e:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.payment.shipping_extract_failed",
                event_id=event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                error_type=type(e).__name__,
            )
            raise PaymentException(
                _("Could not extract shipping information from the order. This is required for payment compliance.")
            ) from e
        base_params.update(kwargs)
        with log_stripe_api_call(
            logger,
            "payment_intent.create",
            event_id=event.pk,
            order_code=payment.order.code,
            payment_id=payment.pk,
            method=method,
        ):
            return stripe.PaymentIntent.create(**base_params)

    def retrieve_payment_intent(self, payment_info, **kwargs):
        intent_id = payment_info["id"]
        with log_stripe_api_call(logger, "payment_intent.retrieve", stripe_object_id=intent_id):
            return stripe.PaymentIntent.retrieve(intent_id, expand=["latest_charge"], **kwargs)


class StripeMethod(BasePaymentProvider):
    identifier = ""
    method = ""
    explanation = ""
    redirect_action_handling = "iframe"
    redirect_in_widget_allowed = True
    confirmation_method = "manual"
    verbose_name = ""

    def __init__(self, event: Event):
        super().__init__(event)
        self.settings = SettingsSandbox("payment", "stripe", event)
        # self.intent_params = method_config['intent_params']
        self.error_handler = StripeErrorHandlerMixin()
        self.intent_factory = PaymentIntentFactory()

    @property
    def test_mode_message(self):
        is_testmode = _stripe_provider_testmode(self.event, self.settings)
        if is_testmode:
            return mark_safe(
                _(
                    "The Stripe plugin is operating in test mode. You can use one of <a {args}>many test "
                    "cards</a> to perform a transaction. No money will actually be transferred."
                ).format(args='href="https://stripe.com/docs/testing#cards" target="_blank"')
            )
        return None

    @property
    def settings_form_fields(self):
        return {}

    @property
    def is_enabled(self) -> bool:
        return self.settings.get("_enabled", as_type=bool) and self.settings.get(f"method_{self.method}", as_type=bool)

    def payment_refund_supported(self, payment: OrderPayment) -> bool:
        return True

    def payment_partial_refund_supported(self, payment: OrderPayment) -> bool:
        return True

    def _log_checkout_prepare_failed(self, outcome: str, **extra: object) -> None:
        log_structured(
            logger,
            logging.WARNING,
            "stripe.checkout.prepare_failed",
            event_id=self.event.pk,
            provider=self.identifier,
            outcome=outcome,
            **extra,
        )

    def checkout_prepare(self, request, cart):
        payment_method_id = request.POST.get(f"stripe_{self.method}_payment_method_id", "") or request.POST.get(
            "stripe_payment_method_id", ""
        )
        request.session[f"payment_stripe_{self.method}_payment_method_id"] = payment_method_id
        if payment_method_id == "":
            self._log_checkout_prepare_failed("missing_payment_method_id")
            messages.warning(request, _("You may need to enable JavaScript for Stripe payments."))
            return False
        return True

    def payment_prepare(self, request, payment):
        return self.checkout_prepare(request, None)

    def _decimal_to_int(self, amount):
        places = settings.CURRENCY_PLACES.get(self.event.currency, 2)
        return int(amount * 10**places)

    def _amount_to_decimal(self, amount):
        return stripe_int_to_decimal(amount, settings.CURRENCY_PLACES.get(self.event.currency, 2))

    def _get_amount(self, payment):
        return self._decimal_to_int(payment.amount)

    def _prepare_api_connect_args(self, payment):
        d = {}
        if self.settings.connect_destination:
            d["transfer_data"] = {"destination": self.settings.connect_destination}
        return d

    def statement_descriptor(self, payment, length=22):
        return "{event}-{code} {eventname}".format(
            event=self.event.slug.upper(),
            code=payment.order.code,
            eventname=re.sub("[^a-zA-Z0-9 ]", "", str(self.event.name)),
        )[:length]

    @property
    def api_config(self):
        if self.settings.connect_client_id and self.settings.connect_user_id:
            return {
                "api_key": (
                    self.settings.connect_secret_key
                    if self.settings.get("endpoint", "live") == "live"
                    and not self.event.testmode
                    and self.settings.connect_secret_key != ""
                    else self.settings.connect_test_secret_key
                ),
                "stripe_account": self.settings.connect_user_id,
            }
        return {
            "api_key": self.settings.secret_key,
        }

    def _log_presale_parse_error(self, payment: OrderPayment, exc: Exception | None = None) -> None:
        log_structured(
            logger,
            logging.WARNING,
            "stripe.payment.presale_render_parse_error",
            event_id=self.event.pk,
            order_code=payment.order.code,
            payment_id=payment.pk,
            provider=self.identifier,
            error_type=type(exc).__name__ if exc is not None else "missing_payment_details",
        )

    def _init_api(self):
        stripe.api_version = getattr(settings, "STRIPE_API_VERSION", "2024-11-20.acacia")
        stripe.set_app_info("eventyay-stripe", version=__version__, url="https://github.com/fossasia/eventyay-stripe")
        log_structured(
            logger,
            logging.DEBUG,
            "stripe.api.initialized",
            event_id=self.event.pk,
            provider=self.identifier,
            uses_connect=_uses_stripe_connect(self.settings),
            testmode=_stripe_provider_testmode(self.event, self.settings),
            api_version=stripe.api_version,
        )

    def _intent_api_args(self, request, payment):
        return {}

    def is_moto(self, request, payment=None) -> bool:
        return False

    def checkout_confirm_render(self, request) -> str:
        """Override method"""
        template = get_template("plugins/stripe/checkout_payment_confirm.html")
        ctx = {
            "request": request,
            "event": self.event,
            "settings": self.settings,
            "provider": self,
        }
        return template.render(ctx)

    def payment_pending_render(self, request, payment) -> str:
        if payment.info:
            payment_info = json.loads(payment.info)
        else:
            payment_info = None
        template = get_template("plugins/stripe/pending.html")
        context = {
            "request": request,
            "event": self.event,
            "settings": self.settings,
            "provider": self,
            "order": payment.order,
            "payment": payment,
            "payment_info": payment_info,
            "payment_hash": hashlib.sha1(payment.order.secret.lower().encode()).hexdigest(),
        }
        return template.render(context)

    def matching_id(self, payment: OrderPayment):
        return payment.info_data.get("id", None)

    def api_payment_details(self, payment: OrderPayment):
        return {
            "id": payment.info_data.get("id", None),
            "payment_method": payment.info_data.get("payment_method", None),
        }

    def payment_control_render(self, request, payment) -> str:
        payment_method_details = {}
        if payment.info:
            payment_info = json.loads(payment.info)
            if "amount" in payment_info:
                payment_info["amount"] /= 10 ** settings.CURRENCY_PLACES.get(self.event.currency, 2)
            # add details to render
            if "latest_charge" in payment_info and isinstance(payment_info.get("latest_charge"), dict):
                payment_method_details = payment_info.get("latest_charge", {}).get("payment_method_details", {})
        else:
            payment_info = None
        template = get_template("plugins/stripe/control.html")
        return template.render(
            {
                "request": request,
                "event": self.event,
                "settings": self.settings,
                "payment_info": payment_info,
                "payment": payment,
                "method": self.method,
                "provider": self,
                "details": payment_method_details,
            }
        )

    def _redirect_payment(self, intent, request, payment):
        intent_id = getattr(intent, "id", None)
        if intent.status == "requires_action":
            payment.info = str(intent)
            payment.state = OrderPayment.PAYMENT_STATE_CREATED
            payment.save()
            log_structured(
                logger,
                logging.INFO,
                "stripe.payment.requires_action",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                stripe_object_id=intent_id,
            )
            return self._perform_sca_redirect(request, payment)
        if intent.status == "requires_confirmation":
            payment.info = str(intent)
            payment.state = OrderPayment.PAYMENT_STATE_CREATED
            payment.save()
            log_structured(
                logger,
                logging.INFO,
                "stripe.payment.requires_confirmation",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                stripe_object_id=intent_id,
            )
            self._confirm_intent(request, payment)
        elif intent.status == "succeeded" and intent.latest_charge.paid:
            try:
                payment.info = str(intent)
                payment.confirm()
                log_structured(
                    logger,
                    logging.INFO,
                    "stripe.payment.confirmed",
                    event_id=self.event.pk,
                    order_code=payment.order.code,
                    payment_id=payment.pk,
                    stripe_object_id=intent_id,
                    provider=self.identifier,
                )
            except Quota.QuotaExceededException as e:
                log_structured(
                    logger,
                    logging.WARNING,
                    "stripe.payment.quota_exceeded",
                    event_id=self.event.pk,
                    order_code=payment.order.code,
                    payment_id=payment.pk,
                    stripe_object_id=intent_id,
                )
                raise PaymentException(str(e)) from e
            except SendMailException as e:
                log_structured(
                    logger,
                    logging.ERROR,
                    "stripe.payment.confirmation_mail_failed",
                    event_id=self.event.pk,
                    order_code=payment.order.code,
                    payment_id=payment.pk,
                    stripe_object_id=intent_id,
                    error_type=type(e).__name__,
                )
                raise PaymentException(_("There was an error sending the confirmation mail.")) from e
        elif intent.status == "processing":
            if request:
                messages.warning(
                    request,
                    _("Your payment is pending completion.We will inform you as soon as the payment completed."),
                )
            payment.info = str(intent)
            payment.state = OrderPayment.PAYMENT_STATE_PENDING
            payment.save()
            log_structured(
                logger,
                logging.INFO,
                "stripe.payment.processing",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                stripe_object_id=intent_id,
            )
        elif intent.status == "requires_payment_method":
            if request:
                messages.warning(request, _("Your payment failed. Please try again."))
            payment.fail(info=str(intent))
            log_structured(
                logger,
                logging.WARNING,
                "stripe.payment.requires_payment_method",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                stripe_object_id=intent_id,
            )
        else:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.payment.intent_failed",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                stripe_object_id=intent_id,
                intent_status=getattr(intent, "status", None),
            )
            payment.fail(info=str(intent))
            raise PaymentException(_("Stripe reported an error: %s") % intent.last_payment_error.message)

    def payment_is_valid_session(self, request):
        return request.session.get(f"payment_stripe_{self.method}_payment_method_id", "") != ""

    def _perform_sca_redirect(self, request, payment):
        url = build_absolute_uri(
            self.event,
            "plugins:eventyay_stripe:sca",
            kwargs={
                "order": payment.order.code,
                "payment": payment.pk,
                "hash": payment.order.tagged_secret("plugins:eventyay_stripe"),
            },
        )

        if not self.redirect_in_widget_allowed and request.session.get("iframe_session", False):
            redirect_url = build_absolute_uri(self.event, "plugins:eventyay_stripe:redirect")
            data = signing.dumps({"url": url, "session": {}}, salt="safe-redirect")
            return f"{redirect_url}?{urlencode({'data': data})}"

        return url

    def _handle_intent_response(self, request, payment, intent=None):
        def create_payment_intent(self, payment, payment_method_id, idempotency_key_seed, request, params):
            with log_stripe_api_call(
                logger,
                "payment_intent.create",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                method=self.method,
            ):
                return stripe.PaymentIntent.create(
                    amount=self._get_amount(payment),
                    currency=self.event.currency.lower(),
                    payment_method=payment_method_id,
                    **payment_method_types_params(self.method),
                    confirmation_method=self.confirmation_method,
                    confirm=True,
                    description=f"{self.event.slug.upper()}-{payment.order.code}",
                    metadata={
                        "order": str(payment.order.id),
                        "event": self.event.id,
                        "code": payment.order.code,
                    },
                    idempotency_key=f"{self.event.id}{payment.order.code}{idempotency_key_seed}",
                    return_url=build_absolute_uri(
                        self.event,
                        "plugins:eventyay_stripe:sca.return",
                        kwargs={
                            "order": payment.order.code,
                            "payment": payment.pk,
                            "hash": payment.order.tagged_secret("plugins:eventyay_stripe"),
                        },
                    ),
                    expand=["latest_charge"],
                    **self._prepare_api_connect_args(payment),
                    **self.api_config,
                    **self._intent_api_args(request, payment),
                    **params,
                )

        def retrieve_payment_intent(payment_info):
            if "id" in payment_info:
                return self.intent_factory.retrieve_payment_intent(payment_info, **self.api_config)

        try:
            if self.payment_is_valid_session(request):
                method = f"payment_stripe_{self.method}_payment_method_id"
                payment_method_id = request.session.get(method)
                # create a new payment intent
                params = {}

                if self.method == "card":
                    params["statement_descriptor_suffix"] = self.statement_descriptor(payment)
                else:
                    params["statement_descriptor"] = self.statement_descriptor(payment)

                if self.is_moto(request, payment):
                    params["payment_method_options"] = {"card": {"moto": True}}

                params.update(self._prepare_api_connect_args(payment))
                params.update(self.api_config)
                params.update(self._intent_api_args(request, payment))
                intent = self.intent_factory.create_payment_intent(
                    payment=payment,
                    event=self.event,
                    payment_method_id=payment_method_id,
                    method=self.method,
                    confirmation_method=self.confirmation_method,
                    idempotency_key_seed=payment_method_id or payment.full_id,
                    kwargs=params,
                )
                # intent = create_payment_intent(payment, payment_method_id, idempotency_key_seed, request, params)
            else:
                # get payment intent
                payment_info = json.loads(payment.info)
                if not intent and "id" in payment_info:
                    intent = retrieve_payment_intent(payment_info)
        except stripe.error.CardError as e:
            self.error_handler.handle_card_error(e, payment)
        except stripe.error.StripeError as e:
            self.error_handler.handle_stripe_error(e, payment)
        else:
            # stripe update: change source to intent
            ReferencedStripeObject.objects.get_or_create(
                reference=intent.id,
                defaults={"order": payment.order, "payment": payment},
            )
            # redirect payment by intent status
            self._redirect_payment(intent, request, payment)
            return None

    def _confirm_intent(self, request, payment):
        """Confirm the Payment Intent"""
        self._init_api()

        try:
            payment_info = json.loads(payment.info)
            intent_id = payment_info["id"]

            with log_stripe_api_call(
                logger,
                "payment_intent.confirm",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                stripe_object_id=intent_id,
            ):
                intent = stripe.PaymentIntent.confirm(
                    intent_id,
                    return_url=build_absolute_uri(
                        self.event,
                        "plugins:eventyay_stripe:sca.return",
                        kwargs={
                            "order": payment.order.code,
                            "payment": payment.pk,
                            "hash": payment.order.tagged_secret("plugins:eventyay_stripe"),
                        },
                    ),
                    expand=["latest_charge"],
                    **self.api_config,
                )

            payment.info = str(intent)
            payment.save()

            self._handle_intent_response(request, payment)
        except stripe.error.CardError as e:
            err = e.json_body["error"] if e.json_body else {"message": str(e)}
            log_structured(
                logger,
                logging.WARNING,
                "stripe.payment.card_error",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                **extract_safe_stripe_error(e),
            )
            payment.fail(
                info={
                    "error": True,
                    "message": err["message"],
                }
            )
            raise PaymentException(_("Stripe reported an error with your card: %s"), err["message"]) from e
        except stripe.error.InvalidRequestError as e:
            err = e.json_body["error"] if e.json_body else {"message": str(e)}
            log_structured(
                logger,
                logging.ERROR,
                "stripe.payment.confirm_failed",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                **extract_safe_stripe_error(e),
            )
            payment.fail(
                info={
                    "error": True,
                    "message": err["message"],
                }
            )
            raise PaymentException(
                _(
                    "We had trouble communicating with Stripe. Please try again and get in touch "
                    "with us if this problem persists."
                )
            ) from e

    def execute_payment(self, request: HttpRequest, payment: OrderPayment):
        self._init_api()
        try:
            # Stripe version upgrade: change from source to payment intent
            return self._handle_intent_response(request, payment)
        except stripe.error.StripeError as e:
            self.error_handler.handle_stripe_error(e, payment)
        finally:
            method = f"payment_stripe_{self.method}_payment_method_id"
            if method in request.session:
                del request.session[method]

    def redirect(self, request, url):
        if request.session.get("iframe_session", False):
            signer = signing.Signer(salt="safe-redirect")
            return (
                build_absolute_uri(request.event, "plugins:eventyay_stripe:redirect")
                + "?url="
                + urllib.parse.quote(signer.sign(url))
            )
        else:
            return str(url)

    def shred_payment_info(self, obj: OrderPayment):
        if obj.info:
            obj.info = json.dumps(shredded_stripe_payment_info(obj.info_data))
            obj.save(update_fields=["info"])

        shredded_entries = 0
        for entry in obj.order.all_logentries().filter(action_type="eventyay.plugins.stripe.event").exclude(data=""):
            payload = entry.parsed_data
            if not isinstance(payload, dict):
                payload = {}
            summary = {key: payload[key] for key in ("type", "id", "created") if key in payload}
            data = payload.get("data")
            if isinstance(data, dict) and "object" in data:
                summary["data"] = {"object": shredded_stripe_webhook_object(data["object"])}
            entry.data = json.dumps(summary)
            entry.shredded = True
            entry.save(update_fields=["data", "shredded"])
            shredded_entries += 1
        log_structured(
            logger,
            logging.INFO,
            "stripe.payment.shredded",
            event_id=self.event.pk,
            order_code=obj.order.code,
            payment_id=obj.pk,
            log_entries_shredded=shredded_entries,
        )

    @transaction.atomic()
    def execute_refund(self, refund: OrderRefund):
        self._init_api()

        payment_info = refund.payment.info_data
        OrderPayment.objects.select_for_update().get(pk=refund.payment.pk)

        if not payment_info:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.refund.missing_payment_info",
                event_id=self.event.pk,
                order_code=refund.order.code,
                payment_id=refund.payment_id,
                refund_id=refund.pk,
            )
            raise PaymentException(_("No payment information found."))

        try:
            if payment_info["id"].startswith("pi_"):
                # update stripe: change charges -> latest_charge attribute
                if "latest_charge" in payment_info and isinstance(payment_info.get("latest_charge"), dict):
                    chargeid = payment_info["latest_charge"]["id"]
                elif "latest_charge" in payment_info and isinstance(payment_info.get("latest_charge"), str):
                    chargeid = payment_info["latest_charge"]
                else:
                    chargeid = payment_info["charges"]["data"][0]["id"]
            else:
                chargeid = payment_info["id"]

            log_structured(
                logger,
                logging.INFO,
                "stripe.refund.started",
                event_id=self.event.pk,
                order_code=refund.order.code,
                payment_id=refund.payment_id,
                refund_id=refund.pk,
                stripe_object_id=chargeid,
            )
            refund_connect_args = {"reverse_transfer": True} if self.settings.connect_destination else {}
            application_fee_amount = payment_info.get("application_fee_amount")
            if isinstance(application_fee_amount, int) and application_fee_amount > 0:
                refund_connect_args["refund_application_fee"] = True

            # stripe update: from Charge to Refund
            # doc: https://docs.stripe.com/api/refunds?lang=python
            with log_stripe_api_call(
                logger,
                "refund.create",
                event_id=self.event.pk,
                order_code=refund.order.code,
                payment_id=refund.payment_id,
                refund_id=refund.pk,
                stripe_object_id=chargeid,
            ):
                r = stripe.Refund.create(
                    charge=chargeid,
                    amount=self._get_amount(refund),
                    **self.api_config,
                    **refund_connect_args,
                )
        except (
            stripe.error.InvalidRequestError,
            stripe.error.AuthenticationError,
            stripe.error.APIConnectionError,
        ) as e:
            err = e.json_body["error"] if e.json_body and "error" in e.json_body else {"message": str(e)}
            log_structured(
                logger,
                logging.ERROR,
                "stripe.refund.failed",
                event_id=self.event.pk,
                order_code=refund.order.code,
                payment_id=refund.payment_id,
                refund_id=refund.pk,
                **extract_safe_stripe_error(e),
            )
            refund.info_data = err
            refund.state = OrderRefund.REFUND_STATE_FAILED
            refund.execution_date = now()
            refund.save()
            refund.order.log_action(
                "eventyay.event.order.refund.failed",
                {
                    "local_id": refund.local_id,
                    "provider": refund.provider,
                    "error": str(e),
                },
            )
            raise PaymentException(
                _(
                    "We had trouble communicating with Stripe. Please try again and contact "
                    "support if the problem persists."
                )
            ) from e
        except stripe.error.StripeError as err:
            log_structured(
                logger,
                logging.ERROR,
                "stripe.refund.stripe_error",
                event_id=self.event.pk,
                order_code=refund.order.code,
                payment_id=refund.payment_id,
                refund_id=refund.pk,
                **extract_safe_stripe_error(err),
            )
            raise PaymentException(_("Stripe returned an error")) from err
        else:
            refund.info = str(r)
            refund_log_fields = {
                "event_id": self.event.pk,
                "order_code": refund.order.code,
                "payment_id": refund.payment_id,
                "refund_id": refund.pk,
                "stripe_object_id": getattr(r, "id", None),
                "refund_status": r.status,
            }
            if r.status == "succeeded":
                refund.done()
                log_structured(logger, logging.INFO, "stripe.refund.completed", **refund_log_fields)
            elif r.status == "pending":
                # Stripe has accepted the refund but not paid it out yet; the refund.updated webhook completes it.
                refund.state = OrderRefund.REFUND_STATE_TRANSIT
                refund.save()
                log_structured(logger, logging.INFO, "stripe.refund.pending", **refund_log_fields)
            elif r.status in ("failed", "canceled"):
                refund.state = OrderRefund.REFUND_STATE_FAILED
                refund.execution_date = now()
                refund.save()
                log_structured(logger, logging.WARNING, "stripe.refund.failed", **refund_log_fields)
            else:
                log_structured(logger, logging.INFO, "stripe.refund.response_received", **refund_log_fields)


class Redirector(StripeMethod):
    """Stripe Redirect Payment Method via Stripe system"""

    redirect_action_handling = "redirect"
    verbose_name = ""

    def payment_is_valid_session(self, request):
        method = f"payment_stripe_{self.method}_payment_method_id"
        return method in request.session

    def checkout_prepare(self, request, cart):
        request.session[f"payment_stripe_{self.method}_payment_method_id"] = None
        return True

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": self.method,
            }
        }

    def payment_form_render(self, request) -> str:
        template = get_template("plugins/stripe/checkout_payment_form_simple_noform.html")
        context = {
            "event": self.event,
            "request": request,
            "settings": self.settings,
            "explanation": self.explanation,
        }
        return template.render(context)


class StripeCreditCard(StripeMethod):
    """Represent Stripe Credit Card payment method"""

    identifier = "stripe"
    verbose_name = _("Credit card via Stripe")
    public_name = _("Credit card")
    method = "card"
    explanation = _("Stripe Payment via Credit Card")

    def payment_form_render(self, request, total) -> str:
        account = get_stripe_account_key(self)
        if not RegisteredApplePayDomain.objects.filter(account=account, domain=request.host).exists():
            stripe_verify_domain.apply_async(args=(self.event.pk, request.host))
            log_structured(
                logger,
                logging.INFO,
                "stripe.task.verify_domain.enqueued",
                event_id=self.event.pk,
                domain=request.host,
            )

        template = get_template("plugins/stripe/checkout_payment_form_cc.html")
        ctx = {
            "request": request,
            "event": self.event,
            "total": self._decimal_to_int(total),
            "settings": self.settings,
            "is_moto": self.is_moto(request),
        }
        return template.render(ctx)

    def payment_is_valid_session(self, request):
        return bool(
            request.session.get("payment_stripe_payment_method_id")
            or request.session.get("payment_stripe_card_payment_method_id")
        )

    def checkout_prepare(self, request, cart):
        if "payment_stripe_brand" in request.session:
            request.session["payment_stripe_card_brand"] = request.session["payment_stripe_brand"]
        if "payment_stripe_last4" in request.session:
            request.session["payment_stripe_card_last4"] = request.session["payment_stripe_last4"]
        request.session["payment_stripe_card_brand"] = request.POST.get("stripe_card_brand", "")
        request.session["payment_stripe_card_last4"] = request.POST.get("stripe_card_last4", "")
        payment_method_id = request.POST.get("stripe_card_payment_method_id", "") or request.POST.get(
            "stripe_payment_method_id", ""
        )
        request.session["payment_stripe_card_payment_method_id"] = payment_method_id
        return super().checkout_prepare(request, cart)

    def execute_payment(self, request: HttpRequest, payment: OrderPayment):
        self._init_api()
        try:
            return self._handle_intent_response(request, payment)
        finally:
            if "payment_stripe_payment_method_id" in request.session:
                del request.session["payment_stripe_payment_method_id"]
            if "payment_stripe_card_payment_method_id" in request.session:
                del request.session["payment_stripe_card_payment_method_id"]

    def is_moto(self, request, payment=None) -> bool:
        # We don't have a payment yet when checking if we should display the MOTO-flag
        # However, before we execute the payment, we absolutely have to check if the request-SalesChannel as well as
        # the order are tagged as a reseller-transaction. Else, a user with a valid reseller-session might be able
        # to place a MOTO transaction trough the WebShop.

        moto = (
            self.settings.get("reseller_moto", False, as_type=bool) and request.sales_channel.identifier == "resellers"
        )

        return moto and payment.order.sales_channel == "resellers" if payment else moto

    def _handle_intent_response(self, request, payment, intent=None):
        try:
            if self.payment_is_valid_session(request):
                payment_method_id = request.session.get(
                    f"payment_stripe_{self.method}_payment_method_id"
                ) or request.session.get("payment_stripe_payment_method_id")
                # Create a payment intent
                # https://docs.stripe.com/api/payment_intents/create
                params = {}
                if self.is_moto(request, payment):
                    params["payment_method_options"] = {"card": {"moto": True}}

                statement_descriptor = self.statement_descriptor(payment)

                if self.method == "card":
                    params["statement_descriptor_suffix"] = statement_descriptor
                else:
                    params["statement_descriptor"] = statement_descriptor

                params.update(self._prepare_api_connect_args(payment))
                params.update(self.api_config)
                params.update(self._intent_api_args(request, payment))
                intent = self.intent_factory.create_payment_intent(
                    payment=payment,
                    event=self.event,
                    payment_method_id=payment_method_id,
                    method=self.method,
                    confirmation_method=self.confirmation_method,
                    idempotency_key_seed=payment_method_id or payment.full_id,
                    kwargs=params,
                )
            else:
                payment_info = json.loads(payment.info)
                if not intent:
                    intent = self.intent_factory.retrieve_payment_intent(payment_info, **self.api_config)

        except stripe.error.CardError as e:
            self.error_handler.handle_card_error(e, payment)

        except stripe.error.StripeError as e:
            self.error_handler.handle_stripe_error(e, payment)

        else:
            ReferencedStripeObject.objects.get_or_create(
                reference=intent.id, defaults={"order": payment.order, "payment": payment}
            )
            self._redirect_payment(intent, request, payment)

    def _confirm_intent(self, request, payment):
        self._init_api()

        try:
            payment_info = json.loads(payment.info)
            intent_id = payment_info["id"]

            with log_stripe_api_call(
                logger,
                "payment_intent.confirm",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                stripe_object_id=intent_id,
            ):
                intent = stripe.PaymentIntent.confirm(
                    intent_id,
                    return_url=build_absolute_uri(
                        self.event,
                        "plugins:eventyay_stripe:sca.return",
                        kwargs={
                            "order": payment.order.code,
                            "payment": payment.pk,
                            "hash": hashlib.sha1(payment.order.secret.lower().encode()).hexdigest(),
                        },
                    ),
                    expand=["latest_charge"],
                    **self.api_config,
                )

            payment.info = str(intent)
            payment.save()

            self._handle_intent_response(request, payment)
        except stripe.error.CardError as e:
            err = e.json_body["error"] if e.json_body else {"message": str(e)}
            log_structured(
                logger,
                logging.WARNING,
                "stripe.payment.card_error",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                **extract_safe_stripe_error(e),
            )
            payment.fail(
                info={
                    "error": True,
                    "message": err["message"],
                }
            )
            raise PaymentException(_("Stripe reported an error with your card: %s") % err["message"]) from e
        except stripe.error.InvalidRequestError as e:
            err = e.json_body["error"] if e.json_body else {"message": str(e)}
            log_structured(
                logger,
                logging.ERROR,
                "stripe.payment.confirm_failed",
                event_id=self.event.pk,
                order_code=payment.order.code,
                payment_id=payment.pk,
                **extract_safe_stripe_error(e),
            )
            payment.fail(
                info={
                    "error": True,
                    "message": err["message"],
                }
            )
            raise PaymentException(
                _(
                    "We had trouble communicating with Stripe. Please try again and get in touch "
                    "with us if this problem persists."
                )
            ) from e

    def payment_presale_render(self, payment: OrderPayment) -> str:
        pi = payment.info_data or {}
        card = None
        try:
            payment_data = PaymentInfoData(**pi)  # Validate the payment info data

            if payment_data.latest_charge:
                latest_charge = payment_data.latest_charge
                if isinstance(latest_charge, str):
                    with log_stripe_api_call(
                        logger,
                        "charge.retrieve",
                        event_id=self.event.pk,
                        order_code=payment.order.code,
                        payment_id=payment.pk,
                        stripe_object_id=latest_charge,
                    ):
                        latest_charge = stripe.Charge.retrieve(latest_charge, **self.api_config)
                    validated_charge = LatestCharge(
                        payment_method_details=PaymentMethodDetails(
                            **(stripe_object_to_dict(latest_charge).get("payment_method_details") or {})
                        )
                    )
                    card = validated_charge.payment_method_details.card
                elif isinstance(payment_data.latest_charge, LatestCharge):
                    card = latest_charge.payment_method_details.card

            # Handle source
            elif payment_data.source:
                validated_source = Source(**payment_data.source.model_dump())
                card = validated_source.card

            if not card:
                self._log_presale_parse_error(payment)
                return super().payment_presale_render(payment)
            return (
                f"{self.public_name}: "
                f"{card.brand.title()} "
                f"************{card.last4 or '****'}, "
                f"{_('expires {month}/{year}').format(month=card.exp_month, year=card.exp_year)}"
            )
        except (ValidationError, KeyError) as e:
            self._log_presale_parse_error(payment, e)
            return super().payment_presale_render(payment)


class StripeIdeal(Redirector):
    """Represents the Stripe Ideal payment method integration."""

    identifier = "stripe_ideal"
    verbose_name = _("iDEAL via Stripe")
    public_name = _("iDEAL")
    method = "ideal"
    explanation = _("iDEAL payment via Stripe")
    redirect_in_widget_allowed = False

    def payment_presale_render(self, payment: OrderPayment) -> str:
        pi = payment.info_data or {}
        bank = None
        try:
            payment_data = PaymentInfoData(**pi)  # Validate the payment info data
            if payment_data.latest_charge:
                latest_charge = payment_data.latest_charge
                if isinstance(latest_charge, str):
                    with log_stripe_api_call(
                        logger,
                        "charge.retrieve",
                        event_id=self.event.pk,
                        order_code=payment.order.code,
                        payment_id=payment.pk,
                        stripe_object_id=latest_charge,
                    ):
                        latest_charge = stripe.Charge.retrieve(latest_charge, **self.api_config)
                if latest_charge.payment_method_details:
                    payment_method_details = payment_data.latest_charge.payment_method_details
                    if payment_method_details.ideal:
                        bank = payment_method_details.ideal.bank
            elif payment_data.source:
                bank = payment_data.source.ideal.bank
            else:
                bank = None
            bank = "" if bank is None else bank.replace("_", " ").title()
        except (ValidationError, KeyError) as e:
            self._log_presale_parse_error(payment, e)
            return super().payment_presale_render(payment)


class StripeAlipay(Redirector):
    """Represents the Stripe Alipay payment method integration."""

    identifier = "stripe_alipay"
    verbose_name = _("Alipay via Stripe")
    public_name = _("Alipay")
    method = "alipay"
    explanation = _("Chinese payment system Alipay.")
    confirmation_method = "automatic"


class StripeBancontact(Redirector):
    """Represents the Stripe Bancontact payment method integration."""

    identifier = "stripe_bancontact"
    verbose_name = _("Bancontact via Stripe")
    public_name = _("Bancontact")
    method = "bancontact"
    confirmation_method = "automatic"
    explanation = _("Stripe payment via Bancontact - Belgium payment system.")

    def payment_form_render(self, request) -> str:
        template = get_template("plugins/stripe/checkout_payment_form_simple.html")
        ctx = {
            "request": request,
            "event": self.event,
            "settings": self.settings,
            "explanation": self.explanation,
            "form": self.payment_form(request),
        }
        return template.render(ctx)

    @property
    def payment_form_fields(self):
        """Require Account holder for Bancontact payment"""
        return OrderedDict(
            [
                ("account", forms.CharField(label=_("Account holder"), min_length=3)),
            ]
        )

    def execute_payment(self, request: HttpRequest, payment: OrderPayment):
        try:
            return super().execute_payment(request, payment)
        finally:
            if f"payment_stripe_{self.method}_account" in request.session:
                del request.session[f"payment_stripe_{self.method}_account"]

    def payment_is_valid_session(self, request):
        return request.session.get("payment_stripe_bancontact_account", "") != ""

    def checkout_prepare(self, request, cart):
        form = self.payment_form(request)
        if form.is_valid():
            request.session["payment_stripe_bancontact_payment_method_id"] = None
            request.session["payment_stripe_bancontact_account"] = form.cleaned_data["account"]
            return True
        self._log_checkout_prepare_failed(
            "invalid_payment_form",
            error_fields=",".join(sorted(form.errors.keys())),
        )
        return False

    def payment_presale_render(self, payment: OrderPayment) -> str:
        pi = payment.info_data or {}
        bank = None
        try:
            payment_data = PaymentInfoData(**pi)  # validate
            if payment_data.latest_charge and payment_data.latest_charge.payment_method_details:
                payment_method_details = payment_data.latest_charge.payment_method_details
                if payment_method_details.bankcontact:
                    bank = payment_method_details.bankcontact.bank_name
            elif payment_data.source:
                bank = payment_data.source.bankcontact.bank_name

            if not bank:
                self._log_presale_parse_error(payment)
                return super().payment_presale_render(payment)
            return gettext(f"Bank account at {bank}")
        except (ValidationError, KeyError) as e:
            self._log_presale_parse_error(payment, e)
            return super().payment_presale_render(payment)

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "bancontact",
                "giropay": {},
                "billing_details": {
                    "name": request.session.get(f"payment_stripe_{self.method}_account") or gettext("unknown name")
                },
            }
        }


class StripeSofort(StripeMethod):
    identifier = "stripe_sofort"
    verbose_name = _("SOFORT via Stripe")
    public_name = _("SOFORT")
    method = "sofort"
    redirect_in_widget_allowed = False
    explanation = _("Stripe payment via SOFORT - European countries")

    def payment_form_render(self, request) -> str:
        template = get_template("plugins/stripe/checkout_payment_form_simple.html")
        ctx = {
            "request": request,
            "event": self.event,
            "settings": self.settings,
            "explanation": self.explanation,
            "form": self.payment_form(request),
        }
        return template.render(ctx)

    @property
    def payment_form_fields(self):
        return OrderedDict(
            [
                (
                    "bank_country",
                    forms.ChoiceField(
                        label=_("Country of your bank"),
                        choices=(
                            ("de", _("Germany")),
                            ("at", _("Austria")),
                            ("be", _("Belgium")),
                            ("nl", _("Netherlands")),
                            ("es", _("Spain")),
                        ),
                    ),
                ),
            ]
        )

    def payment_is_valid_session(self, request):
        return request.session.get("payment_stripe_sofort_bank_country", "") != ""

    def checkout_prepare(self, request, cart):
        form = self.payment_form(request)
        if form.is_valid():
            request.session["payment_stripe_sofort_bank_country"] = form.cleaned_data["bank_country"]
            return True
        self._log_checkout_prepare_failed(
            "invalid_payment_form",
            error_fields=",".join(sorted(form.errors.keys())),
        )
        return False

    def payment_can_retry(self, payment):
        return payment.state != OrderPayment.PAYMENT_STATE_PENDING and self._is_still_available(order=payment.order)

    def payment_presale_render(self, payment: OrderPayment) -> str:
        pi = payment.info_data or {}
        try:
            payment_data = PaymentInfoData(**pi)  # Validate the payment info data

            return gettext("Bank account {iban} at {bank}").format(
                iban=f"{payment_data.source.sofort.country}****{payment_data.source.sofort.iban_last4}",
                bank=payment_data.source.sofort.bank_name,
            )
        except (ValidationError, KeyError) as e:
            self._log_presale_parse_error(payment, e)
            return super().payment_presale_render(payment)

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "sofort",
                "sofort": {"country": (request.session.get("payment_stripe_sofort_bank_country") or "DE").upper()},
            }
        }

    def execute_payment(self, request: HttpRequest, payment: OrderPayment):
        try:
            return super().execute_payment(request, payment)
        finally:
            if f"payment_stripe_{self.method}_bank_country" in request.session:
                del request.session[f"payment_stripe_{self.method}_bank_country"]


class StripeEPS(Redirector):
    """Represents the Stripe EPS payment method integration"""

    identifier = "stripe_eps"
    verbose_name = _("EPS via Stripe")
    public_name = _("EPS")
    method = "eps"
    redirect_in_widget_allowed = False
    explanation = _("EPS payment via Stripe  - Austria-based payment method")

    def payment_form_render(self, request) -> str:
        template = get_template("plugins/stripe/checkout_payment_form_simple.html")
        ctx = {
            "request": request,
            "event": self.event,
            "settings": self.settings,
            "explanation": self.explanation,
            "form": self.payment_form(request),
        }
        return template.render(ctx)

    @property
    def payment_form_fields(self):
        return OrderedDict(
            [
                ("account", forms.CharField(label=_("Account holder"))),
            ]
        )

    def payment_is_valid_session(self, request):
        return request.session.get("payment_stripe_eps_payment_method_id", "") != ""

    def checkout_prepare(self, request, cart):
        form = self.payment_form(request)
        if form.is_valid():
            request.session["payment_stripe_eps_payment_method_id"] = None
            request.session["payment_stripe_eps_account"] = form.cleaned_data["account"]
            return True
        self._log_checkout_prepare_failed(
            "invalid_payment_form",
            error_fields=",".join(sorted(form.errors.keys())),
        )
        return False

    def payment_presale_render(self, payment: OrderPayment) -> str:
        pi = payment.info_data or {}
        bank = None
        try:
            payment_data = PaymentInfoData(**pi)  # Validate the payment info data
            if payment_data.latest_charge and payment_data.latest_charge.payment_method_details:
                payment_method_details = pi.latest_charge.payment_method_details
                if payment_method_details.eps:
                    bank = payment_method_details.eps.bank
            elif pi.source and pi.source.eps:
                bank = pi.source.eps.bank
            else:
                bank = ""
            bank = "" if bank is None else bank.replace("_", " ").title()

            return gettext(f"Bank account at {bank}")

        except (ValidationError, KeyError) as e:
            self._log_presale_parse_error(payment, e)
            return super().payment_presale_render(payment)

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "eps",
                "giropay": {},
                "billing_details": {
                    "name": request.session.get("payment_stripe_eps_account") or gettext("unknown name")
                },
            }
        }


class StripeMultibanco(Redirector):
    """Represents the Stripe Multibanco payment method integration"""

    identifier = "stripe_multibanco"
    verbose_name = _("Multibanco via Stripe")
    public_name = _("Multibanco")
    method = "multibanco"
    explanation = _("Multibanco payment via Stripe - Portuguese bank account")
    redirect_in_widget_allowed = False

    def _intent_api_args(self, request, payment):
        return {"payment_method_data": {"type": "multibanco", "billing_details": {"email": payment.order.email}}}


class StripePrzelewy24(Redirector):
    """Represents the Stripe Przelewy24 payment method integration"""

    identifier = "stripe_przelewy24"
    verbose_name = _("Przelewy24 via Stripe")
    public_name = _("Przelewy24")
    method = "p24"
    explanation = _("Przelewy24 via Stripe - Polish payment method")
    redirect_in_widget_allowed = False

    @property
    def is_enabled(self) -> bool:
        return self.settings.get("_enabled", as_type=bool) and self.settings.get("method_przelewy24", as_type=bool)

    def _intent_api_args(self, request, payment):
        return {"payment_method_data": {"type": "p24", "billing_details": {"email": payment.order.email}}}

    def payment_presale_render(self, payment: OrderPayment) -> str:
        pi = payment.info_data or {}
        bank = None
        try:
            payment_data = PaymentInfoData(**pi)  # Validate the payment info data
            if payment_data.latest_charge and payment_data.latest_charge.payment_method_details:
                payment_method_details = payment_data.latest_charge
                if payment_method_details.p24:
                    bank = payment_method_details.p24.bank
            elif payment_data.source:
                bank = payment_data.source.p24.bank
            bank = "" if bank is None else bank.replace("_", " ").title()
            return gettext(f"Bank account at {bank}")
        except (ValidationError, KeyError) as e:
            self._log_presale_parse_error(payment, e)
            return super().payment_presale_render(payment)


class StripeSwish(Redirector):
    identifier = "stripe_swish"
    verbose_name = _("Swish via Stripe")
    public_name = _("Swish")
    method = "swish"
    confirmation_method = "automatic"
    explanation = _(
        "This payment method is available to users of the Swedish apps Swish and BankID. Please have your app ready."
    )

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "swish",
            },
            "payment_method_options": {
                "swish": {
                    "reference": payment.order.full_code,
                },
            },
        }


class StripeWeChatPay(Redirector):
    """Represents the Stripe Webchat payment method integration"""

    identifier = "stripe_wechatpay"
    verbose_name = _("WeChat Pay via Stripe")
    public_name = _("WeChat Pay")
    method = "wechat_pay"
    confirmation_method = "automatic"
    explanation = _("Stripe via Wechatpay - Chinese payment method")

    @property
    def is_enabled(self) -> bool:
        return self.settings.get("_enabled", as_type=bool) and self.settings.get("method_wechatpay", as_type=bool)

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "wechat_pay",
            },
            "payment_method_options": {
                "wechat_pay": {"client": "web"},
            },
        }


class StripeTwint(Redirector):
    identifier = "stripe_twint"
    verbose_name = _("TWINT via Stripe")
    public_name = "TWINT"
    method = "twint"
    confirmation_method = "automatic"
    explanation = _("This payment method is available to users of the Swiss app TWINT. Please have your app ready.")

    def is_allowed(self, request: HttpRequest, total: Decimal = None) -> bool:
        return super().is_allowed(request, total) and request.event.currency == "CHF" and total <= Decimal("5000.00")

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "twint",
            },
        }


class StripeMobilePay(Redirector):
    identifier = "stripe_mobilepay"
    verbose_name = "MobilePay via Stripe"
    public_name = "MobilePay"
    method = "mobilepay"
    confirmation_method = "automatic"
    explanation = _(
        "This payment method is available to MobilePay app users in Denmark and Finland. Please have your app ready."
    )

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "mobilepay",
            },
        }


class StripeRevolutPay(Redirector):
    verbose_name = _("Revolut Pay via Stripe")
    public_name = _("Revolut Pay")
    method = "revolut_pay"
    confirmation_method = "automatic"
    explanation = _(
        "This payment method is available to users of the Revolut app. Please keep your login information available."
    )

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "revolut_pay",
            },
        }


class StripePayPal(Redirector):
    identifier = "stripe_paypal"
    verbose_name = _("PayPal via Stripe")
    public_name = _("PayPal")
    method = "paypal"


class StripeSEPADirectDebit(StripeMethod):
    identifier = "stripe_sepa_debit"
    verbose_name = _("SEPA Debit via Stripe")
    public_name = _("SEPA Debit")
    method = "sepa_debit"
    ia = InvoiceAddress()

    def payment_form_render(self, request: HttpRequest, total: Decimal, order: Order = None) -> str:
        def get_invoice_address():
            if order and getattr(order, "invoice_address", None):
                request._checkout_flow_invoice_address = order.invoice_address
            if not hasattr(request, "_checkout_flow_invoice_address"):
                cs = cart_session(request)
                iapk = cs.get("invoice_address")
                if not iapk:
                    request._checkout_flow_invoice_address = InvoiceAddress()
                else:
                    try:
                        request._checkout_flow_invoice_address = InvoiceAddress.objects.get(pk=iapk, order__isnull=True)
                    except InvoiceAddress.DoesNotExist:
                        request._checkout_flow_invoice_address = InvoiceAddress()
            return request._checkout_flow_invoice_address

        cs = cart_session(request)
        self.ia = get_invoice_address()

        template = get_template("plugins/stripe/sepadirectdebit.html")
        ctx = {
            "request": request,
            "event": self.event,
            "settings": self.settings,
            "form": self.payment_form(request),
            "explanation": self.explanation,
            "email": order.email if order else cs.get("email", ""),
        }
        return template.render(ctx)

    @property
    def payment_form_fields(self):
        return OrderedDict(
            [
                (
                    "accountname",
                    forms.CharField(
                        label=_("Account Holder Name"),
                        initial=self.ia.name,
                    ),
                ),
                (
                    "line1",
                    forms.CharField(
                        label=_("Account Holder Street"),
                        required=False,
                        widget=forms.TextInput(
                            attrs={
                                "data-display-dependency": "#stripe_sepa_debit_country",
                                "data-required-if": "#stripe_sepa_debit_country",
                            }
                        ),
                        initial=self.ia.street,
                    ),
                ),
                (
                    "postal_code",
                    forms.CharField(
                        label=_("Account Holder Postal Code"),
                        required=False,
                        widget=forms.TextInput(
                            attrs={
                                "data-display-dependency": "#stripe_sepa_debit_country",
                                "data-required-if": "#stripe_sepa_debit_country",
                            }
                        ),
                        initial=self.ia.zipcode,
                    ),
                ),
                (
                    "city",
                    forms.CharField(
                        label=_("Account Holder City"),
                        required=False,
                        widget=forms.TextInput(
                            attrs={
                                "data-display-dependency": "#stripe_sepa_debit_country",
                                "data-required-if": "#stripe_sepa_debit_country",
                            }
                        ),
                        initial=self.ia.city,
                    ),
                ),
                (
                    "country",
                    forms.ChoiceField(
                        label=_("Account Holder Country"),
                        required=False,
                        choices=CachedCountries(),
                        widget=forms.Select(
                            attrs={
                                "data-display-dependency": "#stripe_sepa_debit_country",
                                "data-required-if": "#stripe_sepa_debit_country",
                            }
                        ),
                        initial=self.ia.country or guess_country(self.event),
                    ),
                ),
            ]
        )

    def _intent_api_args(self, request, payment):
        return {
            "mandate_data": {
                "customer_acceptance": {
                    "type": "online",
                    "online": {
                        "ip_address": get_client_ip(request),
                        "user_agent": request.META["HTTP_USER_AGENT"],
                    },
                },
            }
        }

    def checkout_prepare(self, request, cart):
        request.session["payment_stripe_sepa_debit_last4"] = request.POST.get("stripe_sepa_debit_last4", "")
        request.session["payment_stripe_sepa_debit_bank"] = request.POST.get("stripe_sepa_debit_bank", "")

        return super().checkout_prepare(request, cart)

    def execute_payment(self, request: HttpRequest, payment: OrderPayment):
        try:
            return super().execute_payment(request, payment)
        finally:
            fields = ["accountname", "line1", "postal_code", "city", "country"]
            for field in fields:
                if f"payment_stripe_sepa_debit_{field}" in request.session:
                    del request.session[f"payment_stripe_sepa_debit_{field}"]


class StripeAffirm(StripeMethod):
    identifier = "stripe_affirm"
    verbose_name = _("Affirm via Stripe")
    public_name = _("Affirm")
    method = "affirm"
    redirect_action_handling = "redirect"

    def payment_is_valid_session(self, request):
        if f"payment_stripe_{self.method}_payment_method_id" in request.session:
            return True
        return False

    def checkout_prepare(self, request, cart):
        request.session[f"payment_stripe_{self.method}_payment_method_id"] = None
        return True

    def is_allowed(self, request: HttpRequest, total: Decimal = None) -> bool:
        return Decimal(50.00) <= total <= Decimal(30000.00) and super().is_allowed(request, total)

    def order_change_allowed(self, order: Order, request: HttpRequest = None) -> bool:
        return Decimal(50.00) <= order.pending_sum <= Decimal(30000.00) and super().order_change_allowed(order, request)

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "affirm",
            }
        }

    def payment_form_render(self, request, total, order=None) -> str:
        template = get_template("plugins/stripe/simple_messaging_noform.html")
        ctx = {
            "request": request,
            "event": self.event,
            "total": self._decimal_to_int(total),
            "explanation": self.explanation,
            "method": self.method,
        }
        return template.render(ctx)


class StripeKlarna(Redirector):
    identifier = "stripe_klarna"
    verbose_name = _("Klarna via Stripe")
    public_name = _("Klarna")
    method = "klarna"
    allowed_countries = {
        "US",
        "CA",
        "AU",
        "NZ",
        "GB",
        "IE",
        "FR",
        "ES",
        "DE",
        "AT",
        "BE",
        "DK",
        "FI",
        "IT",
        "NL",
        "NO",
        "SE",
    }
    redirect_in_widget_allowed = False

    def _detect_country(self, request, order=None):
        def get_invoice_address():
            if order and getattr(order, "invoice_address", None):
                request._checkout_flow_invoice_address = order.invoice_address
            if not hasattr(request, "_checkout_flow_invoice_address"):
                cs = cart_session(request)
                iapk = cs.get("invoice_address")
                if not iapk:
                    request._checkout_flow_invoice_address = InvoiceAddress()
                else:
                    try:
                        request._checkout_flow_invoice_address = InvoiceAddress.objects.get(pk=iapk, order__isnull=True)
                    except InvoiceAddress.DoesNotExist:
                        request._checkout_flow_invoice_address = InvoiceAddress()
            return request._checkout_flow_invoice_address

        ia = get_invoice_address()
        country = None
        if ia.country:
            country = str(ia.country)
        if country not in self.allowed_countries:
            if settings.HAS_GEOIP:
                g = GeoIP2()
                try:
                    res = g.country(get_client_ip(request))
                    if res["country_code"] and len(res["country_code"]) == 2:
                        country = Country(res["country_code"])
                except AddressNotFoundError:
                    pass
            country = country or guess_country(self.event)
        if country not in self.allowed_countries:
            country = self.settings.merchant_country
        if country not in self.allowed_countries:
            country = "DE"
        return country

    def _intent_api_args(self, request, payment):
        return {
            "payment_method_data": {
                "type": "klarna",
                "billing_details": {
                    "email": payment.order.email,
                    "address": {
                        "country": self._detect_country(request, payment.order),
                    },
                },
            }
        }

    def payment_form_render(self, request, total, order=None) -> str:
        template = get_template("plugins/stripe/simple_messaging_noform.html")
        ctx = {
            "request": request,
            "event": self.event,
            "total": self._decimal_to_int(total),
            "method": self.method,
            "explanation": self.explanation,
            "country": self._detect_country(request, order),
        }
        return template.render(ctx)

    def test_mode_message(self):
        is_testmode = _stripe_provider_testmode(self.event, self.settings)
        if is_testmode:
            return mark_safe(
                _(
                    "The Stripe plugin is operating in test mode. You can use one of <a {args}>many test "
                    "cards</a> to perform a transaction. No money will actually be transferred."
                ).format(
                    args='href="https://docs.klarna.com/resources/test-environment/sample-customer-data/" target="_blank"'
                )
            )
        return None
