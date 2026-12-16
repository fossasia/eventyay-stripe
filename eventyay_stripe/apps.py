import logging

from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _

from . import __version__
from .logging_utils import log_structured

logger = logging.getLogger(__name__)


class StripePluginApp(AppConfig):
    default = True
    name = "eventyay_stripe"
    verbose_name = _("Stripe")

    class EventyayPluginMeta:
        name = _("Stripe")
        author = "eventyay"
        version = __version__
        category = "PAYMENT"
        featured = True
        visible = True
        description = _("This plugin allows you to receive credit card payments " + "via Stripe.")

    def ready(self):
        from . import signals, tasks  # NOQA

        log_structured(logger, logging.INFO, "stripe.plugin.ready", version=__version__)


default_app_config = "eventyay-stripe.apps.StripePluginApp"
