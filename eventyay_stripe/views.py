import hashlib
import json
import logging
import re
import urllib.parse
from functools import wraps
from http import HTTPStatus

import stripe
from django.contrib import messages
from django.core import signing
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import Http404, HttpResponse, HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.utils.functional import cached_property
from django.utils.timezone import now
from django.utils.translation import gettext_lazy as _
from django.views import View
from django.views.decorators.clickjacking import xframe_options_exempt
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django.views.generic import TemplateView
from django_scopes import scopes_disabled
from eventyay.base.models import Event, Order, OrderPayment, OrderRefund, Organizer, Quota
from eventyay.base.payment import PaymentException
from eventyay.base.services.locking import LockTimeoutException
from eventyay.base.settings import GlobalSettingsObject
from eventyay.control.permissions import (
    AdministratorPermissionRequiredMixin,
    event_permission_required,
)
from eventyay.control.views.event import DecoupleMixin
from eventyay.control.views.organizer import OrganizerDetailViewMixin
from eventyay.helpers import OF_SELF
from eventyay.helpers.http import redirect_to_url
from eventyay.helpers.stripe_utils import (
    get_stripe_secret_key,
    get_stripe_webhook_secret_key,
)
from eventyay.multidomain.urlreverse import build_absolute_uri, eventreverse

from .logging_utils import extract_safe_stripe_error, log_stripe_api_call, log_structured
from .models import ReferencedStripeObject
from .payment import StripeCreditCard, StripeSettingsHolder
from .tasks import get_domain_for_event, stripe_verify_domain
from .utils import stripe_charge_source_type, stripe_object_to_dict

logger = logging.getLogger(__name__)


@xframe_options_exempt
def redirect_view(request, *args, **kwargs):
    try:
        data = signing.loads(request.GET.get("data", ""), salt="safe-redirect")
    except signing.BadSignature:
        log_structured(logger, logging.WARNING, "stripe.redirect.invalid_signature", outcome="bad_signature")
        return HttpResponseBadRequest("Invalid parameter")

    if "go" in request.GET:
        if "session" in data:
            for k, v in data["session"].items():
                request.session[k] = v
        return redirect(data["url"])
    else:
        params = request.GET.copy()
        params["go"] = "1"
        r = render(
            request,
            "plugins/stripe/redirect.html",
            {
                "url": (
                    build_absolute_uri(request.event, "plugins:eventyay_stripe:redirect")
                    + "?"
                    + urllib.parse.urlencode(params)
                ),
            },
        )
        r._csp_ignore = True
        return r


@scopes_disabled()
def oauth_return(request, *args, **kwargs):
    if "payment_stripe_oauth_event" not in request.session:
        log_structured(
            logger,
            logging.WARNING,
            "stripe.oauth.return_failed",
            outcome="missing_session_event",
        )
        messages.error(request, _("An error occurred during connecting with Stripe, please try again."))
        return redirect("control:index")

    event = get_object_or_404(Event, pk=request.session["payment_stripe_oauth_event"])

    if request.GET.get("state") != request.session["payment_stripe_oauth_token"]:
        log_structured(
            logger,
            logging.WARNING,
            "stripe.oauth.return_failed",
            event_id=event.pk,
            outcome="state_mismatch",
        )
        messages.error(request, _("An error occurred during connecting with Stripe, please try again."))
        return redirect_to_url(
            reverse(
                "control:event.settings.payment.provider",
                kwargs={"organizer": event.organizer.slug, "event": event.slug, "provider": "stripe_settings"},
            )
        )

    gs = GlobalSettingsObject()
    testdata = {}

    try:
        stripe.api_key = (
            gs.settings.payment_stripe_connect_secret_key or gs.settings.payment_stripe_connect_test_secret_key
        )
        code = request.GET.get("code")
        with log_stripe_api_call(logger, "oauth.token", event_id=event.pk):
            data = stripe.OAuth.token(grant_type="authorization_code", code=code)
        if "error" not in data:
            with log_stripe_api_call(
                logger,
                "account.retrieve",
                event_id=event.pk,
                stripe_object_id=data.get("stripe_user_id"),
            ):
                account = stripe_object_to_dict(stripe.Account.retrieve(data["stripe_user_id"], api_key=stripe.api_key))
    except stripe.error.StripeError as e:
        log_structured(
            logger,
            logging.ERROR,
            "stripe.oauth.token_failed",
            event_id=event.pk,
            **extract_safe_stripe_error(e),
        )
        messages.error(request, _("An error occurred during connecting with Stripe, please try again."))
    else:
        if "error" not in data and data["livemode"]:
            try:
                with log_stripe_api_call(logger, "oauth.token_testmode", event_id=event.pk):
                    testdata = stripe.OAuth.token(
                        grant_type="refresh_token",
                        refresh_token=data["refresh_token"],
                        client_secret=gs.settings.payment_stripe_connect_test_secret_key,
                    )
            except stripe.error.StripeError as e:
                log_structured(
                    logger,
                    logging.ERROR,
                    "stripe.oauth.test_token_failed",
                    event_id=event.pk,
                    **extract_safe_stripe_error(e),
                )
                messages.error(request, _("An error occurred during connecting with Stripe, please try again."))
                return redirect(
                    reverse(
                        "control:event.settings.payment.provider",
                        kwargs={"organizer": event.organizer.slug, "event": event.slug, "provider": "stripe_settings"},
                    )
                )

        if "error" in data:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.oauth.provider_error",
                event_id=event.pk,
                error_code=data.get("error"),
                livemode=False,
            )
            messages.error(request, _("Stripe returned an error: {}").format(data["error_description"]))
        elif data["livemode"] and "error" in testdata:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.oauth.provider_error",
                event_id=event.pk,
                error_code=testdata.get("error"),
                livemode=True,
            )
            messages.error(request, _("Stripe returned an error: {}").format(testdata["error_description"]))
        else:
            messages.success(
                request,
                _("Your Stripe account is now connected to eventyay. You can change the settings in detail below."),
            )
            event.settings.payment_stripe_publishable_key = data["stripe_publishable_key"]
            event.settings.payment_stripe_connect_refresh_token = data["refresh_token"]
            event.settings.payment_stripe_connect_user_id = data["stripe_user_id"]
            event.settings.payment_stripe_merchant_country = account.get("country")
            if (
                account.get("business_name")
                or account.get("name")
                or account.get("email")
                or account.get("settings", {}).get("dashboard", {}).get("display_name")
            ):
                event.settings.payment_stripe_connect_user_name = (
                    account.get("business_profile", {}).get("name")
                    or account.get("business_name")
                    or account.get("display_name")
                    or account.get("email")
                    or account.get("settings", {}).get("dashboard", {}).get("display_name")
                )

            if data["livemode"]:
                event.settings.payment_stripe_publishable_test_key = testdata["stripe_publishable_key"]
            else:
                event.settings.payment_stripe_publishable_test_key = event.settings.payment_stripe_publishable_key

            enabled_plugin = bool(request.session.get("payment_stripe_oauth_enable", False))
            if enabled_plugin:
                event.settings.payment_stripe__enabled = True
                del request.session["payment_stripe_oauth_enable"]
                log_structured(
                    logger,
                    logging.INFO,
                    "stripe.plugin.enabled",
                    event_id=event.pk,
                    enabled=True,
                    source="oauth_connect",
                )

            resulting_enabled = bool(event.settings.get("payment_stripe__enabled", as_type=bool))
            log_structured(
                logger,
                logging.INFO,
                "stripe.oauth.connected",
                event_id=event.pk,
                livemode=bool(data.get("livemode")),
                connect_user_id=data.get("stripe_user_id"),
                merchant_country=account.get("country"),
                enabled=resulting_enabled,
            )
            domain = get_domain_for_event(event)
            stripe_verify_domain.apply_async(args=(event.pk, domain))
            log_structured(
                logger,
                logging.INFO,
                "stripe.task.verify_domain.enqueued",
                event_id=event.pk,
                domain=domain,
            )

    return redirect(
        reverse(
            "control:event.settings.payment.provider",
            kwargs={"organizer": event.organizer.slug, "event": event.slug, "provider": "stripe_settings"},
        )
    )


@csrf_exempt
@require_POST
@scopes_disabled()
def webhook(request, *args, **kwargs):
    # Refer: https://stripe.com/docs/webhooks
    try:
        payload = request.body
        if not payload:
            log_structured(logger, logging.WARNING, "stripe.webhook.rejected", outcome="empty_payload")
            return HttpResponse("Empty payload", status=HTTPStatus.BAD_REQUEST)
        event_json = json.loads(payload.decode("utf-8"))
        sig_header = request.META.get("HTTP_STRIPE_SIGNATURE")
        stripe.api_key = get_stripe_secret_key()
        webhook_secret_key = get_stripe_webhook_secret_key()
        # Verify the event with the Stripe library
        stripe.Webhook.construct_event(payload, sig_header, webhook_secret_key)
    except AttributeError as e:
        log_structured(
            logger,
            logging.WARNING,
            "stripe.webhook.rejected",
            outcome="invalid_signature_header",
            error_type=type(e).__name__,
        )
        return HttpResponse("Cannot verify Stripe signature", status=HTTPStatus.BAD_REQUEST)
    except (json.decoder.JSONDecodeError, ValueError) as e:
        # Invalid payload
        log_structured(
            logger,
            logging.WARNING,
            "stripe.webhook.rejected",
            outcome="invalid_payload",
            error_type=type(e).__name__,
        )
        return HttpResponse("Invalid payload", status=HTTPStatus.BAD_REQUEST)
    except stripe.error.SignatureVerificationError as e:
        # Invalid signature
        log_structured(
            logger,
            logging.WARNING,
            "stripe.webhook.rejected",
            outcome="invalid_signature",
            **extract_safe_stripe_error(e),
        )
        return HttpResponse("Invalid Stripe signature", status=HTTPStatus.BAD_REQUEST)

    stripe_event_id = event_json.get("id")
    stripe_event_type = event_json.get("type")
    livemode = event_json.get("livemode")
    obj = event_json["data"]["object"]
    if (obj_type := obj["object"]) == "charge":
        func = charge_webhook
        objid = obj["id"]
        lookup_ids = [objid, (obj.get("source") or {}).get("id")]
    elif obj_type == "refund":
        func = charge_webhook
        objid = obj.get("charge")
        if not objid:
            log_structured(
                logger,
                logging.INFO,
                "stripe.webhook.ignored",
                stripe_event_id=stripe_event_id,
                stripe_event_type=stripe_event_type,
                object_type=obj_type,
                outcome="missing_charge_id",
            )
            return HttpResponse("Unable to detect event", status=HTTPStatus.OK)
        lookup_ids = [objid, obj.get("payment_intent")]
    elif obj_type == "dispute":
        func = charge_webhook
        objid = obj["charge"]
        lookup_ids = [objid]
    elif obj_type == "source":
        func = source_webhook
        objid = obj["id"]
        lookup_ids = [objid]
    elif obj_type == "payment_intent":
        func = paymentintent_webhook
        objid = obj["id"]
        lookup_ids = [objid]
    else:
        log_structured(
            logger,
            logging.DEBUG,
            "stripe.webhook.ignored",
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            object_type=obj_type,
            outcome="unhandled_object_type",
        )
        return HttpResponse("Not interested in this data type", status=HTTPStatus.OK)

    log_structured(
        logger,
        logging.INFO,
        "stripe.webhook.received",
        stripe_event_id=stripe_event_id,
        stripe_event_type=stripe_event_type,
        object_type=obj_type,
        object_id=objid,
        livemode=livemode,
    )

    rso = (
        ReferencedStripeObject.objects.select_related("order", "order__event")
        .filter(reference__in=[lid for lid in lookup_ids if lid])
        .first()
    )
    if rso:
        return func(rso.order.event, event_json, objid, rso)
    else:
        if obj_type == "charge" and "payment_intent" in obj:
            # If we receive a charge webhook *before* the payment intent webhook, we don't know the charge ID yet
            # and can't match it -- but we know the payment intent ID!
            try:
                rso = ReferencedStripeObject.objects.select_related("order", "order__event").get(
                    reference=event_json["data"]["object"]["payment_intent"]
                )
                return func(rso.order.event, event_json, objid, rso)
            except ReferencedStripeObject.DoesNotExist:
                log_structured(
                    logger,
                    logging.INFO,
                    "stripe.webhook.ignored",
                    stripe_event_id=stripe_event_id,
                    stripe_event_type=stripe_event_type,
                    object_type=obj_type,
                    object_id=objid,
                    outcome="event_not_detected",
                )
                return HttpResponse("Unable to detect event", status=HTTPStatus.OK)
        elif hasattr(request, "event") and func != paymentintent_webhook:
            # This is a legacy integration from back when didn't have ReferencedStripeObject. This can't happen for
            # payment intents or charges connected with payment intents since they didn't exist back then. Our best
            # hope is to go for request.event and see if we can find the order ID.
            return func(request.event, event_json, objid, None)

        # Okay, this is probably not an event that concerns us, maybe other applications talk to the same stripe
        # account
        log_structured(
            logger,
            logging.INFO,
            "stripe.webhook.ignored",
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            object_type=obj_type,
            object_id=objid,
            outcome="event_not_detected",
        )
        return HttpResponse("Unable to detect event", status=HTTPStatus.OK)


SOURCE_TYPES = {
    "sofort": "stripe_sofort",
    "three_d_secure": "stripe",
    "card": "stripe",
    "sepa_debit": "stripe_sepa_debit",
    "ideal": "stripe_ideal",
    "alipay": "stripe_alipay",
    "bancontact": "stripe_bancontact",
}


def charge_webhook(event, event_json, charge_id, rso):
    stripe_event_id = event_json.get("id")
    stripe_event_type = event_json.get("type")
    prov = StripeCreditCard(event)
    prov._init_api()

    try:
        with log_stripe_api_call(logger, "charge.retrieve", event_id=event.pk, stripe_object_id=charge_id):
            charge = stripe.Charge.retrieve(
                charge_id,
                expand=["dispute", "refunds", "payment_intent", "payment_intent.latest_charge"],
                **prov.api_config,
            )
    except stripe.error.StripeError as exc:
        log_structured(
            logger,
            logging.ERROR,
            "stripe.webhook.charge_retrieve_failed",
            event_id=event.pk,
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            stripe_object_id=charge_id,
            **extract_safe_stripe_error(exc),
        )
        return HttpResponse("Charge not found", status=HTTPStatus.INTERNAL_SERVER_ERROR)

    metadata = charge["metadata"]
    if "event" not in metadata:
        log_structured(
            logger,
            logging.INFO,
            "stripe.webhook.ignored",
            event_id=event.pk,
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            stripe_object_id=charge_id,
            outcome="missing_event_metadata",
        )
        return HttpResponse("Event not given in charge metadata", status=HTTPStatus.OK)

    if int(metadata["event"]) != event.pk:
        log_structured(
            logger,
            logging.INFO,
            "stripe.webhook.ignored",
            event_id=event.pk,
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            stripe_object_id=charge_id,
            outcome="event_mismatch",
        )
        return HttpResponse("Not interested in this event", status=HTTPStatus.OK)

    if rso and rso.payment:
        order = rso.payment.order
        payment = rso.payment
    elif rso:
        order = rso.order
        payment = None
    else:
        try:
            order = event.orders.get(id=metadata["order"])
        except Order.DoesNotExist:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.webhook.ignored",
                event_id=event.pk,
                stripe_event_id=stripe_event_id,
                stripe_event_type=stripe_event_type,
                stripe_object_id=charge_id,
                outcome="order_not_found",
            )
            return HttpResponse("Order not found", status=HTTPStatus.OK)
        payment = None

    with transaction.atomic():
        # Lock the order first: deliveries for a charge without a payment yet would both find
        # nothing to lock below and each create a payment or the same refunds.
        Order.objects.select_for_update(of=OF_SELF).get(pk=order.pk)
        if payment:
            payment = OrderPayment.objects.select_for_update(of=OF_SELF).get(pk=payment.pk)
        else:
            payment = (
                order.payments.filter(
                    info__icontains=charge["id"],
                    provider__startswith="stripe",
                    amount=prov._amount_to_decimal(charge["amount"]),
                )
                .select_for_update(of=OF_SELF)
                .last()
            )
        if not payment:
            payment = order.payments.create(
                state=OrderPayment.PAYMENT_STATE_CREATED,
                provider=SOURCE_TYPES.get(stripe_charge_source_type(charge), "stripe"),
                amount=prov._amount_to_decimal(charge["amount"]),
                info=str(charge),
            )

        if payment.provider != prov.identifier:
            prov = payment.payment_provider
            prov._init_api()

        order.log_action("eventyay.plugins.stripe.event", data=event_json)

        has_refunds = charge["amount_refunded"] or charge["refunds"]["total_count"] or charge["dispute"]
        # A succeeded charge was paid even if it was later refunded or disputed, so confirm a payment
        # that is still open before recording the refunds against it. Only reopen a canceled or failed
        # payment when nothing was refunded.
        reopenable_states = (OrderPayment.PAYMENT_STATE_CANCELED, OrderPayment.PAYMENT_STATE_FAILED)
        if charge["status"] == "succeeded" and (
            payment.state in (OrderPayment.PAYMENT_STATE_PENDING, OrderPayment.PAYMENT_STATE_CREATED)
            or (payment.state in reopenable_states and not has_refunds)
        ):
            try:
                if getattr(charge, "payment_intent", None):
                    payment.info = str(charge.payment_intent)
                payment.confirm()
                log_structured(
                    logger,
                    logging.INFO,
                    "stripe.webhook.payment_confirmed",
                    event_id=event.pk,
                    order_code=order.code,
                    payment_id=payment.pk,
                    stripe_event_id=stripe_event_id,
                    stripe_object_id=charge_id,
                )
            except LockTimeoutException:
                log_structured(
                    logger,
                    logging.WARNING,
                    "stripe.webhook.lock_timeout",
                    event_id=event.pk,
                    order_code=order.code,
                    payment_id=payment.pk,
                    stripe_event_id=stripe_event_id,
                    stripe_object_id=charge_id,
                )
                return HttpResponse("Lock timeout, please try again.", status=HTTPStatus.SERVICE_UNAVAILABLE)
            except Quota.QuotaExceededException:
                log_structured(
                    logger,
                    logging.WARNING,
                    "stripe.webhook.quota_exceeded",
                    event_id=event.pk,
                    order_code=order.code,
                    payment_id=payment.pk,
                    stripe_event_id=stripe_event_id,
                    stripe_object_id=charge_id,
                )
                pass
        if has_refunds:
            known_refunds = [r.info_data.get("id") for r in payment.refunds.all()]
            migrated_refund_amounts = [r.amount for r in payment.refunds.all() if not r.info_data.get("id")]
            # Done refunds are tracked as well: Stripe may report a refund as succeeded and fail it later
            # (e.g. a card that rejects the credit), which only arrives through a refund update webhook.
            tracked_refunds = {
                local.info_data.get("id"): local
                for local in payment.refunds.filter(
                    state__in=(OrderRefund.REFUND_STATE_TRANSIT, OrderRefund.REFUND_STATE_DONE)
                )
                if local.info_data.get("id")
            }
            if stripe_object_to_dict(charge["refunds"]).get("has_more"):
                with log_stripe_api_call(
                    logger,
                    "refund.list",
                    event_id=event.pk,
                    order_code=order.code,
                    payment_id=payment.pk,
                    stripe_object_id=charge["id"],
                ):
                    refunds_iter = list(
                        stripe.Refund.list(charge=charge["id"], limit=100, **prov.api_config).auto_paging_iter()
                    )
            else:
                refunds_iter = charge["refunds"]["data"]
            for r in refunds_iter:
                if local := tracked_refunds.pop(r["id"], None):
                    if r["status"] == "succeeded" and local.state == OrderRefund.REFUND_STATE_TRANSIT:
                        local.done()
                    elif r["status"] in ("failed", "canceled"):
                        was_done = local.state == OrderRefund.REFUND_STATE_DONE
                        local.state = OrderRefund.REFUND_STATE_FAILED
                        local.execution_date = now()
                        local.save()
                        if (
                            was_done
                            and payment.state == OrderPayment.PAYMENT_STATE_REFUNDED
                            and payment.refunded_amount < payment.amount
                        ):
                            # The failed refund no longer covers the payment, so the money is still with us.
                            payment.state = OrderPayment.PAYMENT_STATE_CONFIRMED
                            payment.save(update_fields=["state"])
                        payment.order.log_action(
                            "eventyay.event.order.refund.failed",
                            {"local_id": local.local_id, "provider": local.provider},
                        )
                a = prov._amount_to_decimal(r["amount"])
                if r["status"] in ("failed", "canceled"):
                    continue

                if a in migrated_refund_amounts:
                    migrated_refund_amounts.remove(a)
                    continue

                if r["id"] not in known_refunds:
                    refund_info = json.dumps(stripe_object_to_dict(r))
                    if r["status"] == "pending":
                        ref = payment.order.refunds.create(
                            state=OrderRefund.REFUND_STATE_TRANSIT,
                            source=OrderRefund.REFUND_SOURCE_EXTERNAL,
                            amount=a,
                            order=payment.order,
                            payment=payment,
                            provider=payment.provider,
                            info=refund_info,
                        )
                        payment.order.log_action(
                            "eventyay.event.order.refund.created.externally",
                            {"local_id": ref.local_id, "provider": ref.provider},
                        )
                    else:
                        payment.create_external_refund(amount=a, info=refund_info)
                    known_refunds.append(r["id"])
            if charge["dispute"]:
                if charge["dispute"]["status"] != "won" and charge["dispute"]["id"] not in known_refunds:
                    a = prov._amount_to_decimal(charge["dispute"]["amount"])
                    if a in migrated_refund_amounts:
                        migrated_refund_amounts.remove(a)
                    else:
                        payment.create_external_refund(amount=a, info=str(charge["dispute"]))
        elif charge["status"] == "failed" and payment.state in (
            OrderPayment.PAYMENT_STATE_PENDING,
            OrderPayment.PAYMENT_STATE_CREATED,
        ):
            payment.fail(info=str(charge))
            log_structured(
                logger,
                logging.INFO,
                "stripe.webhook.payment_failed",
                event_id=event.pk,
                order_code=order.code,
                payment_id=payment.pk,
                stripe_event_id=stripe_event_id,
                stripe_object_id=charge_id,
            )

    return HttpResponse(status=HTTPStatus.OK)


def source_webhook(event, event_json, source_id, rso):
    stripe_event_id = event_json.get("id")
    stripe_event_type = event_json.get("type")
    prov = StripeCreditCard(event)
    prov._init_api()
    try:
        with log_stripe_api_call(logger, "source.retrieve", event_id=event.pk, stripe_object_id=source_id):
            src = stripe.Source.retrieve(source_id, **prov.api_config)
    except stripe.error.StripeError as exc:
        log_structured(
            logger,
            logging.ERROR,
            "stripe.webhook.source_retrieve_failed",
            event_id=event.pk,
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            stripe_object_id=source_id,
            **extract_safe_stripe_error(exc),
        )
        return HttpResponse("Charge not found", status=500)

    metadata = src["metadata"]
    if "event" not in metadata:
        log_structured(
            logger,
            logging.INFO,
            "stripe.webhook.ignored",
            event_id=event.pk,
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            stripe_object_id=source_id,
            outcome="missing_event_metadata",
        )
        return HttpResponse("Event not given in charge metadata", status=HTTPStatus.OK)

    if int(metadata["event"]) != event.pk:
        log_structured(
            logger,
            logging.INFO,
            "stripe.webhook.ignored",
            event_id=event.pk,
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            stripe_object_id=source_id,
            outcome="event_mismatch",
        )
        return HttpResponse("Not interested in this event", status=HTTPStatus.OK)

    with transaction.atomic():
        if rso and rso.payment:
            order = rso.payment.order
            payment = rso.payment
        elif rso:
            order = rso.order
            payment = None
        else:
            try:
                order = event.orders.get(id=metadata["order"])
            except Order.DoesNotExist:
                return HttpResponse("Order not found", status=HTTPStatus.OK)
            payment = None

        # Lock the order so concurrent deliveries for a new source cannot both create a payment.
        Order.objects.select_for_update(of=OF_SELF).get(pk=order.pk)
        if payment:
            payment = OrderPayment.objects.select_for_update(of=OF_SELF).get(pk=payment.pk)
        else:
            payment = (
                order.payments.filter(
                    info__icontains=src["id"],
                    provider__startswith="stripe",
                    amount=prov._amount_to_decimal(src["amount"]) if src["amount"] is not None else order.total,
                )
                .select_for_update(of=OF_SELF)
                .last()
            )
        if not payment:
            payment = order.payments.create(
                state=OrderPayment.PAYMENT_STATE_CREATED,
                provider=SOURCE_TYPES.get(src["type"], "stripe"),
                amount=prov._amount_to_decimal(src["amount"]) if src["amount"] is not None else order.total,
                info=str(src),
            )

        if payment.provider != prov.identifier:
            prov = payment.payment_provider
            prov._init_api()

        order.log_action("eventyay.plugins.stripe.event", data=event_json)
        go = (
            event_json["type"] == "source.chargeable"
            and payment.state in (OrderPayment.PAYMENT_STATE_PENDING, OrderPayment.PAYMENT_STATE_CREATED)
            and src.status == "chargeable"
        )
        if go:
            try:
                prov._charge_source(None, source_id, payment)
            except PaymentException as exc:
                log_structured(
                    logger,
                    logging.ERROR,
                    "stripe.webhook.source_charge_failed",
                    event_id=event.pk,
                    order_code=order.code,
                    payment_id=payment.pk,
                    stripe_event_id=stripe_event_id,
                    stripe_object_id=source_id,
                    error_type=type(exc).__name__,
                )
            else:
                log_structured(
                    logger,
                    logging.INFO,
                    "stripe.webhook.source_charged",
                    event_id=event.pk,
                    order_code=order.code,
                    payment_id=payment.pk,
                    stripe_event_id=stripe_event_id,
                    stripe_object_id=source_id,
                )
        elif src.status == "failed":
            payment.fail(info=str(src))
            log_structured(
                logger,
                logging.INFO,
                "stripe.webhook.payment_failed",
                event_id=event.pk,
                order_code=order.code,
                payment_id=payment.pk,
                stripe_event_id=stripe_event_id,
                stripe_object_id=source_id,
            )
        elif src.status == "canceled" and payment.state in (
            OrderPayment.PAYMENT_STATE_PENDING,
            OrderPayment.PAYMENT_STATE_CREATED,
        ):
            payment.info = str(src)
            payment.state = OrderPayment.PAYMENT_STATE_CANCELED
            payment.save()
            log_structured(
                logger,
                logging.INFO,
                "stripe.webhook.payment_canceled",
                event_id=event.pk,
                order_code=order.code,
                payment_id=payment.pk,
                stripe_event_id=stripe_event_id,
                stripe_object_id=source_id,
            )

    return HttpResponse(status=HTTPStatus.OK)


def paymentintent_webhook(event, event_json, paymentintent_id, rso):
    stripe_event_id = event_json.get("id")
    stripe_event_type = event_json.get("type")
    prov = StripeCreditCard(event)
    prov._init_api()

    try:
        with log_stripe_api_call(
            logger,
            "payment_intent.retrieve",
            event_id=event.pk,
            order_code=rso.order.code,
            payment_id=rso.payment_id,
            stripe_object_id=paymentintent_id,
        ):
            paymentintent = stripe.PaymentIntent.retrieve(paymentintent_id, expand=["latest_charge"], **prov.api_config)
    except stripe.error.StripeError as exc:
        log_structured(
            logger,
            logging.ERROR,
            "stripe.webhook.payment_intent_retrieve_failed",
            event_id=event.pk,
            order_code=rso.order.code,
            payment_id=rso.payment_id,
            stripe_event_id=stripe_event_id,
            stripe_event_type=stripe_event_type,
            stripe_object_id=paymentintent_id,
            **extract_safe_stripe_error(exc),
        )
        return HttpResponse("Charge not found", status=HTTPStatus.INTERNAL_SERVER_ERROR)

    if paymentintent.latest_charge:
        ReferencedStripeObject.objects.get_or_create(
            reference=paymentintent.latest_charge.id, defaults={"order": rso.payment.order, "payment": rso.payment}
        )

    if event_json["type"] == "payment_intent.payment_failed":
        rso.payment.fail(info=event_json)
        log_structured(
            logger,
            logging.INFO,
            "stripe.webhook.payment_failed",
            event_id=event.pk,
            order_code=rso.order.code,
            payment_id=rso.payment_id,
            stripe_event_id=stripe_event_id,
            stripe_object_id=paymentintent_id,
        )

    return HttpResponse(status=HTTPStatus.OK)


def _log_permission_denied(resource: str, permission: str):
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(request, *args, **kwargs):
            def _emit():
                log_structured(
                    logger,
                    logging.WARNING,
                    "stripe.permission.denied",
                    event_id=getattr(getattr(request, "event", None), "pk", None),
                    organizer_id=getattr(getattr(request, "organizer", None), "pk", None),
                    resource=resource,
                    permission=permission,
                    outcome="permission_denied",
                )

            try:
                response = view_func(request, *args, **kwargs)
            except PermissionDenied:
                _emit()
                raise
            if getattr(response, "status_code", None) == HTTPStatus.FORBIDDEN:
                _emit()
            return response

        return wrapped

    return decorator


@_log_permission_denied("stripe_oauth_disconnect", "can_change_event_settings")
@event_permission_required("can_change_event_settings")
def oauth_disconnect(request, **kwargs):
    if request.method != "POST":
        return render(request, "plugins/stripe/oauth_disconnect.html", {})

    del request.event.settings.payment_stripe_publishable_key
    del request.event.settings.payment_stripe_publishable_test_key
    del request.event.settings.payment_stripe_connect_access_token
    del request.event.settings.payment_stripe_connect_refresh_token
    del request.event.settings.payment_stripe_connect_user_id
    del request.event.settings.payment_stripe_connect_user_name
    request.event.settings.payment_stripe__enabled = False
    log_structured(
        logger,
        logging.INFO,
        "stripe.plugin.disabled",
        event_id=request.event.pk,
        enabled=False,
        source="oauth_disconnect",
    )
    log_structured(
        logger,
        logging.INFO,
        "stripe.oauth.disconnected",
        event_id=request.event.pk,
        organizer_id=request.event.organizer_id,
        enabled=False,
    )
    messages.success(request, _("Your Stripe account has been disconnected."))

    return redirect_to_url(
        reverse(
            "control:event.settings.payment.provider",
            kwargs={
                "organizer": request.event.organizer.slug,
                "event": request.event.slug,
                "provider": "stripe_settings",
            },
        )
    )


class StripeOrderView(View):
    def dispatch(self, request, *args, **kwargs):
        try:
            self.order = request.event.orders.get_with_secret_check(
                code=kwargs["order"], received_secret=kwargs["hash"].lower(), tag="plugins:eventyay_stripe"
            )
        except Order.DoesNotExist as e:
            try:
                # try retrieving order with hash (old method)
                self.order = request.event.orders.get(code=kwargs["order"])
                if hashlib.sha1(self.order.secret.lower().encode()).hexdigest() != kwargs["hash"].lower():
                    log_structured(
                        logger,
                        logging.WARNING,
                        "stripe.order_view.not_found",
                        event_id=request.event.pk,
                        order_code=kwargs.get("order"),
                        outcome="invalid_hash",
                    )
                    raise Http404("Unknown order") from e
            except Order.DoesNotExist as exc:
                log_structured(
                    logger,
                    logging.WARNING,
                    "stripe.order_view.not_found",
                    event_id=request.event.pk,
                    order_code=kwargs.get("order"),
                    outcome="order_not_found",
                )
                raise Http404("Unknown order") from exc

        self.payment = get_object_or_404(self.order.payments, pk=kwargs["payment"], provider__startswith="stripe")

        return super().dispatch(request, *args, **kwargs)

    @cached_property
    def pprov(self):
        # Return the payment provider object
        return self.request.event.get_payment_providers()[self.payment.provider]

    def _redirect_to_order(self):
        # Check if the session secret matches the order secret
        if self.request.session.get(
            "payment_stripe_order_secret"
        ) != self.order.secret and not self.payment.provider.startswith("stripe"):
            messages.error(
                self.request,
                _(
                    "Sorry, there was an error in the payment process. "
                    "Please check the link in your emails to continue."
                ),
            )
            return redirect(eventreverse(self.request.event, "presale:event.index"))

        # Redirect to the order page with payment status
        return redirect(
            eventreverse(
                self.request.event,
                "presale:event.order",
                kwargs={"order": self.order.code, "secret": self.order.secret},
            )
            + ("?paid=yes" if self.order.status == Order.STATUS_PAID else "")
        )


@method_decorator(xframe_options_exempt, "dispatch")
class ReturnView(StripeOrderView, View):
    _SOURCE_ID_RE = re.compile(r"^src_[A-Za-z0-9]{1,64}$")

    def get(self, request, *args, **kwargs):
        prov = self.pprov
        prov._init_api()
        source_id = request.GET.get("source")
        safe_source_id = source_id if isinstance(source_id, str) and self._SOURCE_ID_RE.fullmatch(source_id) else None
        try:
            with log_stripe_api_call(
                logger,
                "source.retrieve",
                event_id=request.event.pk,
                order_code=self.order.code,
                payment_id=self.payment.pk,
                stripe_object_id=safe_source_id,
            ):
                src = stripe.Source.retrieve(source_id, **prov.api_config)
        except stripe.error.InvalidRequestError as exc:
            log_structured(
                logger,
                logging.ERROR,
                "stripe.return.source_retrieve_failed",
                event_id=request.event.pk,
                order_code=self.order.code,
                payment_id=self.payment.pk,
                stripe_object_id=safe_source_id,
                **extract_safe_stripe_error(exc),
            )
            messages.error(
                self.request,
                _(
                    "Sorry, there was an error in the payment process. Please check the link "
                    "in your emails to continue."
                ),
            )
            return redirect_to_url(eventreverse(self.request.event, "presale:event.index"))

        if src.client_secret != request.GET.get("client_secret"):
            log_structured(
                logger,
                logging.WARNING,
                "stripe.return.client_secret_mismatch",
                event_id=request.event.pk,
                order_code=self.order.code,
                payment_id=self.payment.pk,
                stripe_object_id=src.id,
                outcome="client_secret_mismatch",
            )
            messages.error(
                self.request,
                _(
                    "Sorry, there was an error in the payment process. Please check the link "
                    "in your emails to continue."
                ),
            )
            return redirect_to_url(eventreverse(self.request.event, "presale:event.index"))

        with transaction.atomic():
            self.order.refresh_from_db()
            self.payment = OrderPayment.objects.select_for_update(of=OF_SELF).get(pk=self.payment.pk)
            if self.payment.state == OrderPayment.PAYMENT_STATE_CONFIRMED:
                if "payment_stripe_token" in request.session:
                    del request.session["payment_stripe_token"]
                return self._redirect_to_order()

            if src.status == "chargeable":
                try:
                    prov._charge_source(request, src.id, self.payment)
                except PaymentException as e:
                    messages.error(request, str(e))
                    return self._redirect_to_order()
                finally:
                    if "payment_stripe_token" in request.session:
                        del request.session["payment_stripe_token"]
            elif src.status == "consumed":
                # Webhook was faster, wow! ;)
                if "payment_stripe_token" in request.session:
                    del request.session["payment_stripe_token"]
                return self._redirect_to_order()
            elif src.status == "pending":
                self.payment.state = OrderPayment.PAYMENT_STATE_PENDING
                self.payment.info = str(src)
                self.payment.save()
            else:  # failed or canceled
                self.payment.fail(info=str(src))
                messages.error(
                    self.request,
                    _(
                        "We had trouble authorizing your card payment. Please try again and "
                        "get in touch with us if this problem persists."
                    ),
                )
        return self._redirect_to_order()


@method_decorator(xframe_options_exempt, "dispatch")
class ScaView(StripeOrderView, View):
    def get(self, request, *args, **kwargs):
        prov = self.pprov
        prov._init_api()
        log_structured(
            logger,
            logging.INFO,
            "stripe.sca.started",
            event_id=request.event.pk,
            order_code=self.order.code,
            payment_id=self.payment.pk,
            payment_state=self.payment.state,
        )

        # Redirect if payment state is final
        if self.payment.state in (
            OrderPayment.PAYMENT_STATE_CONFIRMED,
            OrderPayment.PAYMENT_STATE_CANCELED,
            OrderPayment.PAYMENT_STATE_FAILED,
        ):
            return self._redirect_to_order()

        # Retrieve the PaymentIntent
        payment_info = json.loads(self.payment.info)
        intent = self._get_payment_intent(prov, payment_info)
        if not intent:
            messages.error(self.request, _("Sorry, there was an error in the payment process."))
            return self._redirect_to_order()

        # Handle PaymentIntent next actions
        if self._needs_additional_action(intent):
            return self._handle_additional_action(request, prov, intent)
        else:
            return self._complete_payment(request, prov, intent)

    def _get_payment_intent(self, prov, payment_info):
        """Retrieve the PaymentIntent from Stripe."""
        if "id" in payment_info:
            intent_id = payment_info["id"]
            try:
                with log_stripe_api_call(
                    logger,
                    "payment_intent.retrieve",
                    event_id=self.order.event_id,
                    order_code=self.order.code,
                    payment_id=self.payment.pk,
                    stripe_object_id=intent_id,
                ):
                    return stripe.PaymentIntent.retrieve(intent_id, expand=["latest_charge"], **prov.api_config)
            except stripe.error.InvalidRequestError as exc:
                log_structured(
                    logger,
                    logging.ERROR,
                    "stripe.sca.intent_retrieve_failed",
                    event_id=self.order.event_id,
                    order_code=self.order.code,
                    payment_id=self.payment.pk,
                    stripe_object_id=intent_id,
                    **extract_safe_stripe_error(exc),
                )
        return None

    def _needs_additional_action(self, intent):
        """Check if the PaymentIntent requires further action."""
        return intent.status == "requires_action" and intent.next_action.type in [
            "use_stripe_sdk",
            "redirect_to_url",
            "alipay_handle_redirect",
            "wechat_pay_display_qr_code",
            "swish_handle_redirect_or_display_qr_code",
        ]

    def _handle_additional_action(self, request, prov, intent):
        """Render the SCA template with appropriate context."""
        ctx = {
            "order": self.order,
            "stripe_settings": StripeSettingsHolder(self.order.event).settings,
            "payment_intent_action_type": intent.next_action.type,
        }

        if intent.next_action.type == "redirect_to_url":
            ctx["payment_intent_next_action_redirect_url"] = intent.next_action.redirect_to_url["url"]
            ctx["payment_intent_redirect_action_handling"] = prov.redirect_action_handling
        elif intent.next_action.type in ("use_stripe_sdk", "alipay_handle_redirect", "wechat_pay_display_qr_code"):
            ctx["payment_intent_client_secret"] = intent.client_secret
        elif intent.next_action.type == "multibanco_display_details":
            ctx["payment_intent_next_action_redirect_url"] = intent.next_action.multibanco_display_details[
                "hosted_voucher_url"
            ]
            ctx["payment_intent_redirect_action_handling"] = "redirect"

        r = render(request, "plugins/stripe/sca.html", ctx)
        r._csp_ignore = True
        return r

    def _complete_payment(self, request, prov, intent):
        try:
            prov._handle_intent_response(request, self.payment, intent)
        except PaymentException as e:
            messages.error(request, str(e))

        return self._redirect_to_order()


@method_decorator(xframe_options_exempt, "dispatch")
class ScaReturnView(StripeOrderView, View):
    def get(self, request, *args, **kwargs):
        prov = self.pprov
        log_structured(
            logger,
            logging.INFO,
            "stripe.sca.return_received",
            event_id=request.event.pk,
            order_code=self.order.code,
            payment_id=self.payment.pk,
            payment_state=self.payment.state,
        )

        try:
            prov._handle_intent_response(request, self.payment)
        except PaymentException as e:
            log_structured(
                logger,
                logging.WARNING,
                "stripe.sca.return_failed",
                event_id=request.event.pk,
                order_code=self.order.code,
                payment_id=self.payment.pk,
                error_type=type(e).__name__,
            )
            messages.error(request, str(e))

        self.order.refresh_from_db()
        ctx = {
            "order": self.order,
            "payment_intent_redirect_action_handling": prov.redirect_action_handling,
            "order_url": eventreverse(
                self.request.event,
                "presale:event.order",
                kwargs={"order": self.order.code, "secret": self.order.secret},
            ),
        }

        return render(request, "plugins/stripe/sca_return.html", ctx)


@method_decorator(
    _log_permission_denied("stripe_organizer_settings", "can_change_organizer_settings"),
    name="dispatch",
)
class OrganizerSettingsFormView(
    DecoupleMixin, OrganizerDetailViewMixin, AdministratorPermissionRequiredMixin, TemplateView
):
    model = Organizer
    permission = "can_change_organizer_settings"
    template_name = "plugins/stripe/organizer_stripe.html"
