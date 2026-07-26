"""Render a payment receipt to PDF (WeasyPrint) for attaching to the license-key email.

All fields are sourced from the same data already passed into
send_license_key_email() — no new DB columns, no invented receipt_number.
The existing Payment.invoice_number (see activation.py::_make_invoice_number)
is the only identifier used; razorpay_payment_id/paddle_transaction_id already
serves as the transaction reference, so no separate "receipt number" exists.

WeasyPrint replaced xhtml2pdf here: xhtml2pdf/reportlab silently mis-rendered
several CSS rules (border: none ignored, RGBA PNGs dropped, @font-face and
border-radius no-ops, pdf:pagenumber only working inside removed @frame
blocks) with no warnings, confirmed by comparing raw PDF content-stream
output against a correct browser-rendered preview of the identical HTML.
WeasyPrint is a real CSS engine (Pango/Cairo) — the template needs no
xhtml2pdf-specific workarounds.
"""

import base64
import logging
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML

_log = logging.getLogger("orieon.email")

_TEMPLATE_DIR = Path(__file__).parent
_env = Environment(loader=FileSystemLoader(_TEMPLATE_DIR))

_PROVIDER_DISPLAY = {"razorpay": "Razorpay", "paddle": "Paddle"}

# No GSTIN / registered company yet — "billed by" names the actual individual
# operating Orieon, matching the same disclosure already used in the
# transactional-email footer (email_service/base.py's _simple_base()).
# brand_name (header/logo) stays just "Orieon"; seller_name (legal billing
# party) is the fuller disclosure — same distinction the site already draws.
_BRAND_NAME = "Orieon"
_SELLER_NAME = "Anurag Bheemani, trading as Orieon"
_SELLER_ADDRESS = "Huzurabad, Karimnagar District, Telangana 505049, India"
_SELLER_EMAIL = "hello@orieon.in"

# Embedded as a base64 data URI (local file, not a remote LOGO_URL fetch) so
# PDF rendering has no network dependency. No RGBA-flattening needed —
# WeasyPrint composites transparency correctly, unlike xhtml2pdf/reportlab.
_LOGO_PATH = _TEMPLATE_DIR / "orieon-logo.png"


def _build_logo_data_uri() -> str:
    try:
        return "data:image/png;base64," + base64.b64encode(_LOGO_PATH.read_bytes()).decode("ascii")
    except FileNotFoundError:
        _log.warning(f"[invoice] logo file not found at {_LOGO_PATH}, invoices will render without a logo")
        return ""


_LOGO_DATA_URI = _build_logo_data_uri()


def render_invoice_pdf(
    *,
    invoice_number: str,
    date_paid: str,
    customer_name: str,
    customer_email: str,
    plan_name: str,
    amount_display: str,
    expires_at: str,
    transaction_id: str,
    payment_method: str = "",
    payment_provider: str = "",
    buyer_country: str = "",
) -> bytes | None:
    """Returns PDF bytes, or None if rendering failed (caller should send the
    email without an attachment rather than block on a PDF bug)."""
    try:
        template = _env.get_template("invoice_template.html")
        html = template.render(
            brand_name=_BRAND_NAME,
            seller_name=_SELLER_NAME,
            seller_logo=_LOGO_DATA_URI,
            seller_address=_SELLER_ADDRESS,
            seller_email=_SELLER_EMAIL,
            invoice_number=invoice_number,
            date_paid=date_paid,
            customer_name=customer_name or "Orieon User",
            customer_email=customer_email,
            buyer_country=buyer_country,
            plan_name=plan_name,
            amount_display=amount_display,
            expires_at=expires_at,
            transaction_id=transaction_id or "N/A",
            payment_method=payment_method,
            payment_provider_display=_PROVIDER_DISPLAY.get(payment_provider, payment_provider or "card"),
        )
        return HTML(string=html, base_url=str(_TEMPLATE_DIR)).write_pdf()
    except Exception as e:
        _log.warning(f"[invoice] PDF render failed for invoice={invoice_number}: {e}")
        return None
