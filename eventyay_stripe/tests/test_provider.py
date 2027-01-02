import json
import os
from datetime import timedelta
from decimal import Decimal
from unittest import mock

import pytest

if not os.environ.get("DJANGO_SETTINGS_MODULE"):
    pytest.skip("Django settings are not configured", allow_module_level=True)

import stripe
from django.test import RequestFactory
from django.utils.timezone import now
from django_scopes import scope
from eventyay.base.models import Event, Order, OrderPayment, OrderRefund, Organizer
from eventyay.base.payment import PaymentException
from eventyay.base.settings import GlobalSettingsObject
from stripe import APIConnectionError, CardError

from eventyay_stripe.models import ReferencedStripeObject
from eventyay_stripe.payment import StripeCreditCard, StripeIdeal
from eventyay_stripe.views import ScaView, webhook


@pytest.fixture
def env():
    o = Organizer.objects.create(name="Dummy", slug="dummy")
    with scope(organizer=o):
        event = Event.objects.create(
            organizer=o,
            name="Mega Conf",
            slug="dummy",
            date_from=now(),
            live=True,
            currency="EUR",
        )
        event.settings.set("payment_stripe_secret_key", "sk_test_123")
        event.settings.set("payment_stripe_publishable_key", "pk_test_123")
        o1 = Order.objects.create(
            code="FOOBAR",
            event=event,
            email="dummy@dummy.test",
            status=Order.STATUS_PENDING,
            datetime=now(),
            expires=now() + timedelta(days=10),
            total=Decimal("13.37"),
        )
        yield event, o1


@pytest.fixture(autouse=True)
def no_messages(monkeypatch):
    monkeypatch.setattr("django.contrib.messages.api.add_message", lambda *args, **kwargs: None)


@pytest.fixture
def factory():
    return RequestFactory()


class MockedRefunds:
    pass


class MockedCharge:
    status = ""
    paid = False
    id = "ch_123345345"
    refunds = MockedRefunds()

    def refresh(self):
        pass


class Object:
    pass


class MockedPaymentintent:
    status = ""
    id = "pi_1EUon12Tb35ankTnZyvC3SdE"
    charges = Object()
    charges.data = [MockedCharge()]
    last_payment_error = None

    @property
    def latest_charge(self):
        return self.charges.data[0]


@pytest.mark.django_db
def test_perform_success(env, factory, monkeypatch):
    event, order = env

    def paymentintent_create(**kwargs):
        assert kwargs["amount"] == 1337
        assert kwargs["currency"] == "eur"
        assert kwargs["payment_method"] == "pm_189fTT2eZvKYlo2CvJKzEzeu"
        assert kwargs["description"] == "DUMMY-FOOBAR"
        assert kwargs["statement_descriptor_suffix"] == "DUMMY-FOOBAR Mega Conf"
        c = MockedPaymentintent()
        c.status = "succeeded"
        c.charges.data[0].paid = True
        return c

    monkeypatch.setattr("stripe.PaymentIntent.create", paymentintent_create)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda *args, **kwargs: "https://example.test/stripe/return",
    )
    prov = StripeCreditCard(event)
    prov._init_api()

    app_name = getattr(stripe.app_info, "name", None)
    if app_name is None and isinstance(stripe.app_info, dict):
        app_name = stripe.app_info.get("name")
    assert app_name == "eventyay-stripe"

    req = factory.post(
        "/", {"stripe_payment_method_id": "pm_189fTT2eZvKYlo2CvJKzEzeu", "stripe_last4": "4242", "stripe_brand": "Visa"}
    )
    req.session = {}
    prov.checkout_prepare(req, {})
    assert "payment_stripe_card_payment_method_id" in req.session
    payment = order.payments.create(provider="stripe_cc", amount=order.total)
    prov.execute_payment(req, payment)
    order.refresh_from_db()
    assert order.status == Order.STATUS_PAID


@pytest.mark.django_db
@pytest.mark.parametrize("configured_version", [None, "2026-09-30.endive"])
def test_stripe_provider_api_version(env, settings, monkeypatch, configured_version):
    event, _ = env
    monkeypatch.setattr(stripe, "api_version", None)
    if configured_version is None:
        if hasattr(settings, "STRIPE_API_VERSION"):
            del settings.STRIPE_API_VERSION
    else:
        settings.STRIPE_API_VERSION = configured_version

    StripeCreditCard(event)._init_api()

    assert stripe.api_version == (configured_version or "2024-11-20.acacia")


@pytest.mark.django_db
def test_statement_descriptor_uses_sanitized_event_name(env):
    event, order = env
    payment = order.payments.create(provider="stripe_cc", amount=order.total)
    prov = StripeCreditCard(event)

    assert prov.statement_descriptor(payment) == "DUMMY-FOOBAR Mega Conf"


@pytest.mark.django_db
def test_connect_payment_does_not_collect_application_fee(env):
    event, order = env
    event.settings.set("payment_stripe_connect_client_id", "ca_test")
    event.settings.set("payment_stripe_connect_user_id", "acct_test")
    event.settings.set("payment_stripe_connect_app_fee_percent", "5.00")
    provider = StripeCreditCard(event)
    payment = order.payments.create(provider="stripe_cc", amount=order.total)

    assert "application_fee_amount" not in provider._prepare_api_connect_args(payment)


@pytest.mark.django_db
def test_payment_intent_description_uses_raw_event_name(env, monkeypatch):
    event, order = env
    payment = order.payments.create(provider="stripe_cc", amount=order.total)
    prov = StripeCreditCard(event)
    captured = {}

    def paymentintent_create(**kwargs):
        captured.update(kwargs)
        return MockedPaymentintent()

    monkeypatch.setattr("stripe.PaymentIntent.create", paymentintent_create)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda *args, **kwargs: "https://example.test/stripe/return",
    )

    prov.intent_factory.create_payment_intent(
        payment=payment,
        event=event,
        payment_method_id="pm_test",
        method="card",
        confirmation_method="manual",
        idempotency_key_seed="seed",
        kwargs={
            "statement_descriptor_suffix": prov.statement_descriptor(payment),
            **prov.api_config,
        },
    )

    assert captured["description"] == "DUMMY-FOOBAR"
    assert captured["statement_descriptor_suffix"] == "DUMMY-FOOBAR Mega Conf"


@pytest.mark.django_db
def test_perform_success_zero_decimal_currency(env, factory, monkeypatch):
    event, order = env
    event.currency = "JPY"
    event.save()

    def paymentintent_create(**kwargs):
        assert kwargs["amount"] == 13
        assert kwargs["currency"] == "jpy"
        assert kwargs["payment_method"] == "pm_189fTT2eZvKYlo2CvJKzEzeu"
        c = MockedPaymentintent()
        c.status = "succeeded"
        c.charges.data[0].paid = True
        return c

    monkeypatch.setattr("stripe.PaymentIntent.create", paymentintent_create)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda *args, **kwargs: "https://example.test/stripe/return",
    )
    prov = StripeCreditCard(event)
    req = factory.post(
        "/", {"stripe_payment_method_id": "pm_189fTT2eZvKYlo2CvJKzEzeu", "stripe_last4": "4242", "stripe_brand": "Visa"}
    )
    req.session = {}
    prov.checkout_prepare(req, {})
    assert "payment_stripe_card_payment_method_id" in req.session
    payment = order.payments.create(provider="stripe_cc", amount=order.total)
    prov.execute_payment(req, payment)
    order.refresh_from_db()
    assert order.status == Order.STATUS_PAID


@pytest.mark.django_db
def test_perform_card_error(env, factory, monkeypatch):
    event, order = env

    def paymentintent_create(**kwargs):
        raise CardError(message="Foo", param="foo", code=100)

    monkeypatch.setattr("stripe.PaymentIntent.create", paymentintent_create)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda *args, **kwargs: "https://example.test/stripe/return",
    )
    prov = StripeCreditCard(event)
    req = factory.post(
        "/", {"stripe_payment_method_id": "pm_189fTT2eZvKYlo2CvJKzEzeu", "stripe_last4": "4242", "stripe_brand": "Visa"}
    )
    req.session = {}
    prov.checkout_prepare(req, {})
    assert "payment_stripe_card_payment_method_id" in req.session
    with pytest.raises(PaymentException):
        payment = order.payments.create(provider="stripe_cc", amount=order.total)
        prov.execute_payment(req, payment)
    order.refresh_from_db()
    assert order.status == Order.STATUS_PENDING


@pytest.mark.django_db
def test_perform_stripe_error(env, factory, monkeypatch):
    event, order = env

    def paymentintent_create(**kwargs):
        raise CardError(message="Foo", param="foo", code=100)

    monkeypatch.setattr("stripe.PaymentIntent.create", paymentintent_create)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda *args, **kwargs: "https://example.test/stripe/return",
    )
    prov = StripeCreditCard(event)
    req = factory.post(
        "/", {"stripe_payment_method_id": "pm_189fTT2eZvKYlo2CvJKzEzeu", "stripe_last4": "4242", "stripe_brand": "Visa"}
    )
    req.session = {}
    prov.checkout_prepare(req, {})
    assert "payment_stripe_card_payment_method_id" in req.session
    with pytest.raises(PaymentException):
        payment = order.payments.create(provider="stripe_cc", amount=order.total)
        prov.execute_payment(req, payment)
    order.refresh_from_db()
    assert order.status == Order.STATUS_PENDING


@pytest.mark.django_db
def test_perform_failed(env, factory, monkeypatch):
    event, order = env

    def paymentintent_create(**kwargs):
        assert kwargs["amount"] == 1337
        assert kwargs["currency"] == "eur"
        assert kwargs["payment_method"] == "pm_189fTT2eZvKYlo2CvJKzEzeu"
        c = MockedPaymentintent()
        c.status = "failed"
        c.failure_message = "Foo"
        c.charges.data[0].paid = False
        c.last_payment_error = Object()
        c.last_payment_error.message = "Foo"
        return c

    monkeypatch.setattr("stripe.PaymentIntent.create", paymentintent_create)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda *args, **kwargs: "https://example.test/stripe/return",
    )
    prov = StripeCreditCard(event)
    req = factory.post(
        "/", {"stripe_payment_method_id": "pm_189fTT2eZvKYlo2CvJKzEzeu", "stripe_last4": "4242", "stripe_brand": "Visa"}
    )
    req.session = {}
    prov.checkout_prepare(req, {})
    assert "payment_stripe_card_payment_method_id" in req.session
    with pytest.raises(PaymentException):
        payment = order.payments.create(provider="stripe_cc", amount=order.total)
        prov.execute_payment(req, payment)
    order.refresh_from_db()
    assert order.status == Order.STATUS_PENDING


def _checkout_request(factory, provider_class):
    request = factory.post("/")
    if provider_class is StripeCreditCard:
        request.session = {"payment_stripe_card_payment_method_id": "pm_189fTT2eZvKYlo2CvJKzEzeu"}
    else:
        request.session = {"payment_stripe_ideal_payment_method_id": None}
    return request


@pytest.mark.django_db
@pytest.mark.parametrize("provider_class", [StripeCreditCard, StripeIdeal])
@pytest.mark.parametrize(
    "status, expected_url",
    [("requires_action", "https://example.test/plugins:eventyay_stripe:sca"), ("succeeded", None)],
)
def test_execute_payment_returns_redirect_only_when_action_is_required(
    env, factory, monkeypatch, provider_class, status, expected_url
):
    event, order = env
    intent = MockedPaymentintent()
    intent.status = status
    monkeypatch.setattr(intent.charges.data[0], "paid", True)
    monkeypatch.setattr("stripe.PaymentIntent.create", lambda **kwargs: intent)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda event, urlname, kwargs=None: f"https://example.test/{urlname}",
    )
    provider = provider_class(event)
    payment = order.payments.create(provider=provider.identifier, amount=order.total)

    assert provider.execute_payment(_checkout_request(factory, provider_class), payment) == expected_url

    payment.refresh_from_db()
    if expected_url:
        assert payment.state == OrderPayment.PAYMENT_STATE_CREATED
    else:
        assert payment.state == OrderPayment.PAYMENT_STATE_CONFIRMED


@pytest.mark.django_db
@pytest.mark.parametrize("provider_class", [StripeCreditCard, StripeIdeal])
def test_execute_payment_returns_redirect_when_confirmation_requires_action(env, factory, monkeypatch, provider_class):
    event, order = env

    def intent_with(status):
        # str(intent) is saved as the payment info, and the ID is read back from it
        return stripe.PaymentIntent.construct_from({"id": MockedPaymentintent.id, "status": status}, "sk_test_123")

    confirmed = intent_with("requires_action")
    monkeypatch.setattr("stripe.PaymentIntent.retrieve", lambda *args, **kwargs: retrieved.pop(0))
    monkeypatch.setattr("stripe.PaymentIntent.confirm", lambda *args, **kwargs: confirmed)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda event, urlname, kwargs=None: f"https://example.test/{urlname}",
    )
    # First the saved intent, then the same intent after it was confirmed
    retrieved = [intent_with("requires_confirmation"), confirmed]
    provider = provider_class(event)
    payment = order.payments.create(
        provider=provider.identifier, amount=order.total, info=json.dumps({"id": MockedPaymentintent.id})
    )
    request = factory.post("/")
    request.session = {}

    assert provider.execute_payment(request, payment) == "https://example.test/plugins:eventyay_stripe:sca"
    assert retrieved == []


@pytest.mark.django_db
@pytest.mark.parametrize("provider_class", [StripeCreditCard, StripeIdeal])
@pytest.mark.parametrize(
    "statuses, next_action, expected_url",
    [
        # Confirming asks for another action
        (["requires_confirmation", "requires_action"], "use_stripe_sdk", "plugins:eventyay_stripe:sca"),
        # The page cannot show this action, so sending the buyer back to it would never end
        (["requires_action"], "multibanco_display_details", "presale:event.order"),
    ],
)
def test_sca_view_redirects_again_only_after_confirming(
    env, factory, monkeypatch, provider_class, statuses, next_action, expected_url
):
    event, order = env
    intents = [
        stripe.PaymentIntent.construct_from(
            {"id": MockedPaymentintent.id, "status": status, "next_action": {"type": next_action}}, "sk_test_123"
        )
        for status in statuses
    ]
    monkeypatch.setattr("stripe.PaymentIntent.confirm", lambda *args, **kwargs: intents[-1])
    monkeypatch.setattr("stripe.PaymentIntent.retrieve", lambda *args, **kwargs: intents.pop(0))
    for name in ("payment.build_absolute_uri", "views.eventreverse"):
        monkeypatch.setattr(f"eventyay_stripe.{name}", lambda event, urlname, kwargs=None: f"/{urlname}")
    provider = provider_class(event)
    view = ScaView()
    view.request = factory.get("/")
    view.request.event = event
    view.request.session = {}
    view.order = order
    view.pprov = provider
    view.payment = order.payments.create(
        provider=provider.identifier, amount=order.total, info=json.dumps({"id": MockedPaymentintent.id})
    )

    assert view.get(view.request).url == f"/{expected_url}"
    assert intents == []


@pytest.mark.django_db
def test_refund_success(env, factory, monkeypatch):
    event, order = env

    def refund_create(**kwargs):
        assert kwargs["charge"] == "ch_123345345"
        assert kwargs["amount"] == 1337
        assert "refund_application_fee" not in kwargs
        r = Object()
        r.id = "re_foo"
        r.status = "succeeded"
        return r

    monkeypatch.setattr("stripe.Refund.create", refund_create)
    order.status = Order.STATUS_PAID
    p = order.payments.create(provider="stripe_cc", amount=order.total, info=json.dumps({"id": "ch_123345345"}))
    order.save()
    prov = StripeCreditCard(event)
    refund = order.refunds.create(
        provider="stripe_cc",
        amount=order.total,
        payment=p,
    )
    prov.execute_refund(refund)
    refund.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_DONE


@pytest.mark.django_db
def test_partial_refund_refunds_connect_application_fee(env, monkeypatch):
    event, order = env
    event.settings.set("payment_stripe_connect_client_id", "ca_test")
    event.settings.set("payment_stripe_connect_user_id", "acct_test")

    def refund_create(**kwargs):
        assert kwargs["charge"] == "ch_123345345"
        assert kwargs["amount"] == 500
        assert kwargs["stripe_account"] == "acct_test"
        assert kwargs["refund_application_fee"] is True
        r = Object()
        r.id = "re_foo"
        r.status = "succeeded"
        return r

    monkeypatch.setattr("stripe.Refund.create", refund_create)
    order.status = Order.STATUS_PAID
    payment = order.payments.create(
        provider="stripe_cc",
        amount=order.total,
        info=json.dumps({"id": "ch_123345345", "application_fee_amount": 100}),
    )
    order.save()
    provider = StripeCreditCard(event)
    refund = order.refunds.create(
        provider="stripe_cc",
        amount=Decimal("5.00"),
        payment=payment,
    )

    provider.execute_refund(refund)

    refund.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_DONE


@pytest.mark.django_db
def test_refund_unavailable(env, factory, monkeypatch):
    event, order = env

    def refund_create(**kwargs):
        raise APIConnectionError(message="Foo")

    monkeypatch.setattr("stripe.Refund.create", refund_create)
    order.status = Order.STATUS_PAID
    p = order.payments.create(provider="stripe_cc", amount=order.total, info=json.dumps({"id": "ch_123345345"}))
    order.save()
    prov = StripeCreditCard(event)
    refund = order.refunds.create(provider="stripe_cc", amount=order.total, payment=p)
    with pytest.raises(PaymentException):
        prov.execute_refund(refund)
    refund.refresh_from_db()
    assert refund.state != OrderRefund.REFUND_STATE_DONE


def _paid_refund(order, monkeypatch, status):
    def refund_create(**kwargs):
        r = Object()
        r.id = "re_foo"
        r.status = status
        return r

    monkeypatch.setattr("stripe.Refund.create", refund_create)
    order.status = Order.STATUS_PAID
    p = order.payments.create(provider="stripe_cc", amount=order.total, info=json.dumps({"id": "ch_123345345"}))
    order.save()
    return order.refunds.create(provider="stripe_cc", amount=order.total, payment=p)


@pytest.mark.django_db
def test_refund_pending_stays_in_transit(env, monkeypatch):
    event, order = env
    refund = _paid_refund(order, monkeypatch, "pending")
    StripeCreditCard(event).execute_refund(refund)
    refund.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_TRANSIT


@pytest.mark.django_db
def test_refund_declined_by_stripe_fails(env, monkeypatch):
    event, order = env
    refund = _paid_refund(order, monkeypatch, "failed")
    StripeCreditCard(event).execute_refund(refund)
    refund.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_FAILED


@pytest.mark.django_db
@pytest.mark.parametrize("as_stripe_object", [False, True])
def test_refund_updated_webhook_falls_back_to_payment_intent_and_paginates(env, monkeypatch, as_stripe_object):
    event, order = env
    gs = GlobalSettingsObject()
    gs.settings.set("stripe_webhook_secret_key", "whsec_123")
    gs.settings.set("payment_stripe_webhook_secret", "whsec_123")
    gs.settings.set("payment_stripe_test_secret_key", "sk_test_123")
    gs.settings.set("payment_stripe_connect_test_secret_key", "sk_test_123")

    payment = order.payments.create(
        state=OrderPayment.PAYMENT_STATE_CONFIRMED,
        provider="stripe",
        amount=order.total,
        info=json.dumps({"id": "pi_ref_lookup"}),
    )
    refund = payment.refunds.create(
        order=order,
        state=OrderRefund.REFUND_STATE_TRANSIT,
        source=OrderRefund.REFUND_SOURCE_ADMIN,
        amount=order.total,
        provider="stripe",
        info=json.dumps({"id": "re_old_page"}),
    )
    ReferencedStripeObject.objects.create(
        reference="pi_ref_lookup",
        order=order,
        payment=payment,
    )

    webhook_event = {
        "id": "evt_ref_upd",
        "object": "event",
        "type": "refund.updated",
        "data": {
            "object": {
                "id": "re_old_page",
                "object": "refund",
                "charge": "ch_not_saved_yet",
                "payment_intent": "pi_ref_lookup",
                "status": "succeeded",
            }
        },
    }
    charge_obj = {
        "id": "ch_not_saved_yet",
        "status": "succeeded",
        "amount": 1337,
        "amount_refunded": 1337,
        "metadata": {"event": str(event.pk), "order": str(order.pk)},
        "dispute": None,
        "refunds": {
            "total_count": 11,
            "has_more": True,
            "data": [{"id": "re_recent", "amount": 100, "status": "succeeded"}],
        },
    }
    if as_stripe_object:
        # stripe-python 15+ returns StripeObjects that are no longer dicts.
        charge_obj = stripe.Charge.construct_from(charge_obj, "sk_test_123")
    refund_list_mock = mock.Mock()
    refund_list_mock.auto_paging_iter.return_value = [
        {"id": "re_recent", "amount": 100, "status": "succeeded"},
        {"id": "re_old_page", "amount": 1337, "status": "succeeded"},
    ]

    request = RequestFactory().post(
        "/_stripe/webhook/", data=json.dumps(webhook_event), content_type="application/json"
    )
    request.META["HTTP_STRIPE_SIGNATURE"] = "sig_test"

    with (
        mock.patch("stripe.Webhook.construct_event", return_value=webhook_event),
        mock.patch("stripe.Charge.retrieve", return_value=charge_obj),
        mock.patch("stripe.Refund.list", return_value=refund_list_mock) as list_mock,
    ):
        response = webhook(request)

    assert response.status_code == 200
    list_mock.assert_called_once()
    refund.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_DONE

    # Duplicate delivery is idempotent and creates no extra refunds.
    with (
        mock.patch("stripe.Webhook.construct_event", return_value=webhook_event),
        mock.patch("stripe.Charge.retrieve", return_value=charge_obj),
        mock.patch("stripe.Refund.list", return_value=refund_list_mock),
    ):
        dup = webhook(request)
    assert dup.status_code == 200
    assert payment.refunds.count() == 2  # existing re_old_page + external re_recent


def _configure_stripe_webhook_settings():
    gs = GlobalSettingsObject()
    gs.settings.set("stripe_webhook_secret_key", "whsec_123")
    gs.settings.set("payment_stripe_webhook_secret", "whsec_123")
    gs.settings.set("payment_stripe_test_secret_key", "sk_test_123")
    gs.settings.set("payment_stripe_connect_test_secret_key", "sk_test_123")


@pytest.mark.django_db
@pytest.mark.parametrize("terminal_status", ["failed", "canceled"])
def test_refund_updated_webhook_transitions_pending_to_failed(env, terminal_status):
    event, order = env
    _configure_stripe_webhook_settings()

    payment = order.payments.create(
        state=OrderPayment.PAYMENT_STATE_CONFIRMED,
        provider="stripe",
        amount=order.total,
        info=json.dumps({"id": "ch_fail_1"}),
    )
    refund = payment.refunds.create(
        order=order,
        state=OrderRefund.REFUND_STATE_TRANSIT,
        source=OrderRefund.REFUND_SOURCE_ADMIN,
        amount=order.total,
        provider="stripe",
        info=json.dumps({"id": "re_fail_1"}),
    )
    ReferencedStripeObject.objects.create(reference="ch_fail_1", order=order, payment=payment)

    webhook_event = {
        "id": "evt_ref_fail",
        "object": "event",
        "type": "refund.updated",
        "data": {
            "object": {
                "id": "re_fail_1",
                "object": "refund",
                "charge": "ch_fail_1",
                "status": terminal_status,
            }
        },
    }
    charge_obj = {
        "id": "ch_fail_1",
        "status": "succeeded",
        "amount": 1337,
        "amount_refunded": 0,
        "metadata": {"event": str(event.pk), "order": str(order.pk)},
        "dispute": None,
        "refunds": {
            "total_count": 1,
            "has_more": False,
            "data": [{"id": "re_fail_1", "amount": 1337, "status": terminal_status}],
        },
    }
    request = RequestFactory().post(
        "/_stripe/webhook/",
        data=json.dumps(webhook_event),
        content_type="application/json",
    )
    request.META["HTTP_STRIPE_SIGNATURE"] = "sig_test"

    with (
        mock.patch("stripe.Webhook.construct_event", return_value=webhook_event),
        mock.patch("stripe.Charge.retrieve", return_value=charge_obj),
    ):
        response = webhook(request)

    assert response.status_code == 200
    refund.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_FAILED
    assert order.all_logentries().filter(action_type="eventyay.event.order.refund.failed").exists()


@pytest.mark.django_db
def test_refund_updated_webhook_fails_refund_reported_succeeded_earlier(env):
    # Stripe test card 4000 0000 0000 5126: the refund is created as succeeded and fails asynchronously.
    event, order = env
    _configure_stripe_webhook_settings()
    payment = order.payments.create(
        state=OrderPayment.PAYMENT_STATE_CONFIRMED,
        provider="stripe",
        amount=order.total,
        info=json.dumps({"id": "ch_async_fail"}),
    )
    ReferencedStripeObject.objects.create(reference="ch_async_fail", order=order, payment=payment)
    refund = payment.refunds.create(
        order=order,
        state=OrderRefund.REFUND_STATE_CREATED,
        source=OrderRefund.REFUND_SOURCE_ADMIN,
        amount=order.total,
        provider="stripe",
    )
    with mock.patch(
        "stripe.Refund.create",
        return_value=stripe.Refund.construct_from({"id": "re_async_fail", "status": "succeeded"}, "sk_test_123"),
    ):
        StripeCreditCard(event).execute_refund(refund)
    refund.refresh_from_db()
    payment.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_DONE
    assert payment.state == OrderPayment.PAYMENT_STATE_REFUNDED

    webhook_event = {
        "id": "evt_async_fail",
        "object": "event",
        "type": "charge.refund.updated",
        "data": {
            "object": {
                "id": "re_async_fail",
                "object": "refund",
                "charge": "ch_async_fail",
                "status": "failed",
            }
        },
    }
    charge_obj = {
        "id": "ch_async_fail",
        "status": "succeeded",
        "amount": 1337,
        "amount_refunded": 0,
        "metadata": {"event": str(event.pk), "order": str(order.pk)},
        "dispute": None,
        "refunds": {
            "total_count": 1,
            "has_more": False,
            "data": [{"id": "re_async_fail", "amount": 1337, "status": "failed"}],
        },
    }
    request = RequestFactory().post(
        "/_stripe/webhook/",
        data=json.dumps(webhook_event),
        content_type="application/json",
    )
    request.META["HTTP_STRIPE_SIGNATURE"] = "sig_test"

    with (
        mock.patch("stripe.Webhook.construct_event", return_value=webhook_event),
        mock.patch("stripe.Charge.retrieve", return_value=charge_obj),
    ):
        response = webhook(request)

    assert response.status_code == 200
    refund.refresh_from_db()
    payment.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_FAILED
    assert payment.state == OrderPayment.PAYMENT_STATE_CONFIRMED
    assert order.payment_refund_sum == order.total
    assert order.all_logentries().filter(action_type="eventyay.event.order.refund.failed").exists()


@pytest.mark.django_db
def test_refund_updated_webhook_missing_reference_returns_ok(env):
    _configure_stripe_webhook_settings()
    webhook_event = {
        "id": "evt_missing",
        "object": "event",
        "type": "refund.updated",
        "data": {
            "object": {
                "id": "re_unknown",
                "object": "refund",
                "charge": "ch_unknown",
                "status": "succeeded",
            }
        },
    }
    request = RequestFactory().post(
        "/_stripe/webhook/",
        data=json.dumps(webhook_event),
        content_type="application/json",
    )
    request.META["HTTP_STRIPE_SIGNATURE"] = "sig_test"

    with mock.patch("stripe.Webhook.construct_event", return_value=webhook_event):
        response = webhook(request)

    assert response.status_code == 200
    assert response.content == b"Unable to detect event"


@pytest.mark.django_db
def test_external_pending_refund_stays_in_transit_until_failed(env):
    event, order = env
    _configure_stripe_webhook_settings()
    payment = order.payments.create(
        state=OrderPayment.PAYMENT_STATE_CONFIRMED,
        provider="stripe",
        amount=order.total,
        info=json.dumps({"id": "ch_ext_pending"}),
    )
    ReferencedStripeObject.objects.create(reference="ch_ext_pending", order=order, payment=payment)

    pending_event = {
        "id": "evt_ext_pending",
        "object": "event",
        "type": "charge.refunded",
        "data": {
            "object": {
                "id": "ch_ext_pending",
                "object": "charge",
            }
        },
    }
    pending_charge = {
        "id": "ch_ext_pending",
        "status": "succeeded",
        "amount": 1337,
        "amount_refunded": 1337,
        "metadata": {"event": str(event.pk), "order": str(order.pk)},
        "dispute": None,
        "refunds": {
            "total_count": 1,
            "has_more": False,
            "data": [{"id": "re_ext_1", "amount": 1337, "status": "pending"}],
        },
    }
    request = RequestFactory().post(
        "/_stripe/webhook/",
        data=json.dumps(pending_event),
        content_type="application/json",
    )
    request.META["HTTP_STRIPE_SIGNATURE"] = "sig_test"

    with (
        mock.patch("stripe.Webhook.construct_event", return_value=pending_event),
        mock.patch("stripe.Charge.retrieve", return_value=pending_charge),
    ):
        resp1 = webhook(request)

    assert resp1.status_code == 200
    refund = payment.refunds.get()
    assert refund.state == OrderRefund.REFUND_STATE_TRANSIT

    failed_event = {
        "id": "evt_ext_failed",
        "object": "event",
        "type": "refund.updated",
        "data": {
            "object": {
                "id": "re_ext_1",
                "object": "refund",
                "charge": "ch_ext_pending",
                "status": "failed",
            }
        },
    }
    failed_charge = {
        **pending_charge,
        "amount_refunded": 0,
        "refunds": {
            "total_count": 1,
            "has_more": False,
            "data": [{"id": "re_ext_1", "amount": 1337, "status": "failed"}],
        },
    }
    request2 = RequestFactory().post(
        "/_stripe/webhook/",
        data=json.dumps(failed_event),
        content_type="application/json",
    )
    request2.META["HTTP_STRIPE_SIGNATURE"] = "sig_test"

    with (
        mock.patch("stripe.Webhook.construct_event", return_value=failed_event),
        mock.patch("stripe.Charge.retrieve", return_value=failed_charge),
    ):
        resp2 = webhook(request2)

    assert resp2.status_code == 200
    assert payment.refunds.count() == 1
    refund.refresh_from_db()
    assert refund.state == OrderRefund.REFUND_STATE_FAILED


@pytest.mark.parametrize(
    "api_version,expected",
    [
        ("2024-11-20.acacia", {"payment_method_types": ["card"]}),
        ("2026-09-29.endive", {"payment_method_types": ["card"]}),
        ("2026-09-30.endive", {}),
        ("2026-11-18.endive", {}),
    ],
)
def test_payment_method_types_params_depends_on_api_version(monkeypatch, api_version, expected):
    from eventyay_stripe.payment import payment_method_types_params

    monkeypatch.setattr("stripe.api_version", api_version)
    assert payment_method_types_params("card") == expected


@pytest.mark.django_db
@pytest.mark.parametrize("api_version,sent", [("2024-11-20.acacia", True), ("2026-11-18.endive", False)])
def test_payment_intent_create_sends_payment_method_types_only_when_supported(env, monkeypatch, api_version, sent):
    event, order = env
    payment = order.payments.create(provider="stripe_cc", amount=order.total)
    prov = StripeCreditCard(event)
    captured = {}

    def paymentintent_create(**kwargs):
        captured.update(kwargs)
        return MockedPaymentintent()

    monkeypatch.setattr("stripe.PaymentIntent.create", paymentintent_create)
    monkeypatch.setattr("stripe.api_version", api_version)
    monkeypatch.setattr(
        "eventyay_stripe.payment.build_absolute_uri",
        lambda *args, **kwargs: "https://example.test/stripe/return",
    )

    prov.intent_factory.create_payment_intent(
        payment=payment,
        event=event,
        payment_method_id="pm_test",
        method="card",
        confirmation_method="manual",
        idempotency_key_seed="seed",
        kwargs=prov.api_config,
    )

    assert ("payment_method_types" in captured) is sent
    assert captured["confirmation_method"] == "manual"
    assert captured["return_url"] == "https://example.test/stripe/return"
