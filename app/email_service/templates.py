"""Transactional email template builders."""

from ..config import settings
from .base import SITE_URL, _greeting, _simple_base
from .transport import send_email


async def send_verification_email(to: str, code: str, name: str = "") -> bool:
    greeting = _greeting(name)

    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">{greeting}</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">Verify your <span style="color:#FF4D00;">email</span></h1>
        <p style="margin:0 0 32px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">Thanks for creating an Orieon account. Enter this code in the app to verify your email.</p>

        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-transform:uppercase;letter-spacing:0.14em;">Your verification code</p>
        <p class="code" style="margin:0 0 10px;font-family:'Courier New',Courier,monospace;font-size:38px;font-weight:700;letter-spacing:10px;color:#1a1a1a;">{code}</p>
        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;">Expires in <strong style="color:#555555;">30 minutes</strong>.</p>
    """

    footer_lines = [
        "You received this email because this address was used to create an Orieon account. This is a one time transactional message required to verify ownership of your email. We don't send marketing emails.",
        "Didn't create this account? You can safely ignore this email. No account will be activated without email verification.",
        'Need help? Reach us anytime at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>. We read and reply to every message ourselves.',
    ]

    return await send_email(
        to,
        f"{code}: your Orieon verification code",
        _simple_base("Verify your Orieon account", body, footer_lines,
                      [("Privacy", "/privacy"), ("Terms", "/terms"), ("Refund Policy", "/refund"), ("Help", "/help")]),
    )


async def send_password_reset_email(to: str, code: str) -> bool:
    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">Hi there,</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">Reset your <span style="color:#FF4D00;">password</span></h1>
        <p style="margin:0 0 32px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">We received a request to reset your Orieon password. Enter this code in the app to continue.</p>

        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-transform:uppercase;letter-spacing:0.14em;">Reset code</p>
        <p class="code" style="margin:0 0 10px;font-family:'Courier New',Courier,monospace;font-size:38px;font-weight:700;letter-spacing:10px;color:#1a1a1a;">{code}</p>
        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;">Expires in <strong style="color:#555555;">10 minutes</strong>.</p>
    """

    footer_lines = [
        "You received this because a password reset was requested for this email address on Orieon.",
        "Didn't request this? You can safely ignore this email. Your password will not change unless this code is used.",
        'Need help? Reach us anytime at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>.',
    ]

    return await send_email(
        to,
        "Reset your Orieon password",
        _simple_base("Reset your password", body, footer_lines),
    )


async def send_password_reset_link(to: str, reset_url: str) -> bool:
    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">Hi there,</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">Reset your <span style="color:#FF4D00;">password</span></h1>
        <p style="margin:0 0 28px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">Click the button below to set a new password for your Orieon account.</p>

        <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
          <td style="background-color:#FF4D00;border-radius:6px;">
            <a href="{reset_url}" style="display:inline-block;padding:12px 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;color:#ffffff;text-decoration:none;">Reset Password</a>
          </td>
        </tr></table>

        <p style="margin:20px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;">Or copy this link into your browser:</p>
        <p style="margin:4px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:11px;word-break:break-all;"><a href="{reset_url}" style="color:#FF4D00;text-decoration:underline;">{reset_url}</a></p>
        <p style="margin:14px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;">Expires in <strong style="color:#555555;">10 minutes</strong>.</p>
    """

    footer_lines = [
        "You received this because a password reset was requested for this email address on Orieon.",
        "Didn't request this? You can safely ignore this email. Your password stays unchanged unless this link is used.",
        'Need help? Reach us anytime at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>.',
    ]

    return await send_email(
        to,
        "Reset your Orieon password",
        _simple_base("Reset your password", body, footer_lines),
    )


async def send_waitlist_email(to: str, platform: str) -> bool:
    platform_label = "macOS" if platform == "macos" else "Linux"

    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">Hey there,</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">You're on the <span style="color:#FF4D00;">{platform_label}</span> waitlist</h1>
        <p style="margin:0 0 14px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">Thanks for your interest in Orieon for {platform_label}, that genuinely means a lot. {platform_label} support is on our roadmap and your sign up helps us prioritize it faster.</p>
        <p style="margin:0 0 28px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">The moment {platform_label} support goes live, you'll be the first to know, direct email with the download link, before anyone else.</p>

        <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
          <td style="background-color:#FF4D00;border-radius:6px;">
            <a href="{SITE_URL}/downloads" style="display:inline-block;padding:12px 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;color:#ffffff;text-decoration:none;">View Downloads</a>
          </td>
        </tr></table>

        <div style="height:28px;line-height:28px;font-size:0;">&nbsp;</div>

        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;">While you wait, if you have access to a Windows machine, Orieon is fully available right now, free during beta with all AI features included.</p>
    """

    footer_lines = [
        f"You received this because you signed up for the Orieon {platform_label} waitlist at orieon.in.",
        'Questions? Reach us anytime at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>.',
    ]

    return await send_email(
        to,
        f"You're on the Orieon {platform_label} waitlist",
        _simple_base(f"Orieon for {platform_label}, waitlist confirmed", body, footer_lines,
                      [("Privacy", "/privacy"), ("Help", "/help")]),
    )


async def send_contact_email(sender_name: str, sender_email: str, message: str) -> bool:
    import smtplib
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText

    gmail_user = settings.GMAIL_USER
    gmail_app_password = settings.GMAIL_APP_PASSWORD

    body = f"""
        <h1 class="title" style="margin:0 0 20px;font-family:Arial,Helvetica,sans-serif;font-size:24px;font-weight:600;line-height:1.2;color:#1a1a1a;">New contact message</h1>

        <p style="margin:0 0 4px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-transform:uppercase;letter-spacing:0.1em;">From</p>
        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;color:#1a1a1a;">{sender_name}</p>
        <p style="margin:2px 0 20px;font-family:Arial,Helvetica,sans-serif;font-size:13px;"><a href="mailto:{sender_email}" style="color:#FF4D00;text-decoration:underline;">{sender_email}</a></p>

        <p style="margin:0 0 4px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-transform:uppercase;letter-spacing:0.1em;">Message</p>
        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#444444;line-height:1.7;white-space:pre-wrap;">{message}</p>
    """

    footer_lines = [
        "Reply to this email to respond directly to the sender. This message was submitted through the contact form at orieon.in.",
    ]

    html = _simple_base("New contact message", body, footer_lines)

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"Contact: {sender_name} ({sender_email})"
        msg["From"] = f"Orieon Contact <{gmail_user}>"
        msg["To"] = "hello@orieon.in"
        msg["Reply-To"] = f"{sender_name} <{sender_email}>"
        msg.attach(MIMEText(html, "html"))
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
            smtp.login(gmail_user, gmail_app_password.replace(" ", ""))
            smtp.sendmail(gmail_user, "hello@orieon.in", msg.as_string())
        return True
    except Exception as e:
        print(f"[contact email error] {e}")
        return False


async def send_new_device_email(
    to: str,
    name: str = "",
    device_name: str = "",
    ip: str = "",
    cpu: str = "",
    gpu: str = "",
    ram_mb: int = 0,
    geo_city: str = "",
    geo_country: str = "",
    devices_used: int = 0,
    devices_limit: int = 5,
    all_devices: list | None = None,
) -> bool:
    from datetime import datetime, timezone
    from urllib.parse import quote

    first = name.split()[0] if name else ""
    greeting = f"Hi {first}," if first else "Hi,"
    location = f"{geo_city}, {geo_country}".strip(", ") or "Unknown"
    device_label = device_name or "New Device"
    login_time = datetime.now(timezone.utc).strftime("%d %b %Y, %I:%M %p UTC")
    account_url = f"{SITE_URL}/api/auth/account?email={quote(to)}"

    body = f"""
        <p style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#1a1a1a;">{greeting}</p>
        <p style="margin:0 0 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#444444;line-height:1.7;">Your account was just signed in from a new device we haven't seen before. If this was you, no action is needed. If you don't recognize this, change your password immediately.</p>

        <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
          <td style="background-color:#FF4D00;border-radius:6px;">
            <a href="{account_url}" style="display:inline-block;padding:12px 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;color:#ffffff;text-decoration:none;">Review Account Activity</a>
          </td>
        </tr></table>

        <div style="height:32px;line-height:32px;font-size:0;">&nbsp;</div>

        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Device:</strong> {device_label}</p>
        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Location:</strong> {location}</p>
        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Time:</strong> {login_time}</p>
        <p style="margin:0 0 20px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Device slots:</strong> {devices_used} of {devices_limit} used</p>

        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#888888;line-height:1.7;">To protect your privacy, we don't store your exact location, only the nearest city, based on your device's network address at sign in.</p>
    """

    footer_lines = [
        "You're receiving this because a new device signed in to your Orieon account. We send this automatically every time an unrecognized device is used.",
        "This was you? No action needed, this device is now remembered. Wasn't you? Change your password immediately and review your active devices from your account dashboard.",
        'Questions about account security? Email us at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>.',
    ]

    return await send_email(
        to,
        f"New device signed in: {device_label}",
        _simple_base("New device login detected", body, footer_lines,
                      [("Privacy", "/privacy"), ("Terms", "/terms"), ("Help", "/help")]),
    )


async def send_free_trial_code_email(to: str, code: str, name: str = "", trial_months: int = 1) -> bool:
    greeting = _greeting(name)
    months_s = f"{trial_months} month{'s' if trial_months != 1 else ''}"

    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">{greeting}</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">Your <span style="color:#FF4D00;">{months_s}</span> free trial code</h1>
        <p style="margin:0 0 32px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">Enter this code in the app to activate your free Pro trial. No card required.</p>

        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-transform:uppercase;letter-spacing:0.14em;">Your activation code</p>
        <p class="code" style="margin:0 0 10px;font-family:'Courier New',Courier,monospace;font-size:38px;font-weight:700;letter-spacing:10px;color:#1a1a1a;">{code}</p>
    """

    footer_lines = [
        "You received this because you requested a free trial code for Orieon.",
        'Need help? Reach us anytime at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>.',
    ]

    return await send_email(
        to,
        f"Your {trial_months}-Month Orieon Pro Free Trial is Ready",
        _simple_base("Your Orieon Pro free trial is ready", body, footer_lines,
                      [("Privacy", "/privacy"), ("Help", "/help")]),
    )


async def send_welcome_trial_email(to: str, name: str, trial_months: int, expires_at: str) -> bool:
    greeting = _greeting(name)
    try:
        from datetime import datetime as _dt
        exp = _dt.fromisoformat(expires_at.replace("Z", "+00:00"))
        exp_fmt = exp.strftime("%d %b %Y")
    except Exception:
        exp_fmt = expires_at[:10]

    months_s = f"{trial_months} month{'s' if trial_months != 1 else ''}"

    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">{greeting}</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">Welcome to <span style="color:#FF4D00;">Orieon</span></h1>
        <p style="margin:0 0 28px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">Your email is verified and your account is all set. You're now on a free trial with full Pro access.</p>

        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Trial:</strong> {months_s} free</p>
        <p style="margin:0 0 24px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Valid until:</strong> {exp_fmt}</p>

        <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
          <td style="background-color:#FF4D00;border-radius:6px;">
            <a href="{SITE_URL}/downloads" style="display:inline-block;padding:12px 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;color:#ffffff;text-decoration:none;">Download Orieon</a>
          </td>
        </tr></table>

        <div style="height:24px;line-height:24px;font-size:0;">&nbsp;</div>
        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#888888;line-height:1.7;">After your trial, subscribe to keep Pro access. No action needed right now.</p>
    """

    footer_lines = [
        "You received this because you created and verified an Orieon account. Check your spam folder if you don't see future emails from us.",
        'Questions? Reach us anytime at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>.',
    ]

    return await send_email(
        to,
        "Welcome to Orieon, your free trial is active",
        _simple_base("Welcome to Orieon", body, footer_lines,
                      [("Privacy", "/privacy"), ("Terms", "/terms"), ("Help", "/help")]),
    )


async def send_license_key_email(
    to: str,
    tier: str,
    expires_at: str,
    payment_id: str = "",
    plan_name: str = "",
    amount: str = "",
    name: str = "",
    invoice_number: str = "",
    payment_method: str = "",
    payment_provider: str = "",
    buyer_country: str = "",
    date_paid_override: str = "",
) -> bool:
    """date_paid_override: pass the real captured_at (ISO string) when resending
    an invoice for a payment that didn't just happen — without it, the invoice
    date is "now", which is only correct at original-send time."""
    from datetime import datetime, timezone
    import hashlib

    greeting = _greeting(name)
    tier_display = tier.replace("_", " ").title()
    plan_display = plan_name or f"Orieon {tier_display}"

    now_utc = datetime.now(timezone.utc)
    try:
        from datetime import datetime as _dt
        exp = _dt.fromisoformat(expires_at.replace("Z", "+00:00"))
        exp_fmt = exp.strftime("%d %b %Y")
    except Exception:
        exp_fmt = expires_at[:10]

    if date_paid_override:
        try:
            invoice_date = datetime.fromisoformat(date_paid_override.replace("Z", "+00:00")).strftime("%d %b %Y")
        except Exception:
            invoice_date = now_utc.strftime("%d %b %Y")
    else:
        invoice_date = now_utc.strftime("%d %b %Y")
    if invoice_number:
        invoice_no = invoice_number
    else:
        hash_suffix = hashlib.sha256((payment_id or to).encode()).hexdigest()[:5].upper()
        invoice_no = f"INV-{now_utc.strftime('%Y%m')}-{hash_suffix}"

    txn_display = payment_id or "N/A"
    amount_display = amount or "N/A"

    method_row = f'<p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Payment method:</strong> {payment_method}</p>' if payment_method else ""
    country_row = f'<p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Country:</strong> {buyer_country}</p>' if buyer_country else ""

    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">{greeting}</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">Your <span style="color:#FF4D00;">{plan_display}</span> receipt</h1>
        <p style="margin:0 0 28px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">Thanks for subscribing. Your license is active and ready to use.</p>

        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Invoice:</strong> {invoice_no}</p>
        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Date:</strong> {invoice_date}</p>
        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Amount:</strong> {amount_display}</p>
        {method_row}
        {country_row}
        <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Transaction ID:</strong> {txn_display}</p>
        <p style="margin:0 0 24px;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;"><strong>Valid until:</strong> {exp_fmt}</p>

        <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
          <td style="background-color:#FF4D00;border-radius:6px;">
            <a href="{SITE_URL}" style="display:inline-block;padding:12px 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;color:#ffffff;text-decoration:none;">View Account</a>
          </td>
        </tr></table>
    """

    footer_lines = [
        "This is your receipt for a purchase made on Orieon. Keep this email for your records.",
        'Billing questions? Reach us anytime at <a href="mailto:hello@orieon.in" style="color:#888888;text-decoration:underline;">hello@orieon.in</a>.',
    ]

    html = _simple_base(f"Invoice {invoice_no}: {plan_display}", body, footer_lines,
                         [("Privacy", "/privacy"), ("Refund Policy", "/refund"), ("Help", "/help")])

    from .invoice import render_invoice_pdf
    from .transport import Attachment

    pdf_bytes = render_invoice_pdf(
        invoice_number=invoice_no,
        date_paid=invoice_date,
        customer_name=name,
        customer_email=to,
        plan_name=plan_display,
        amount_display=amount_display,
        expires_at=exp_fmt,
        transaction_id=txn_display,
        payment_method=payment_method,
        payment_provider=payment_provider,
        buyer_country=buyer_country,
    )
    attachments = [Attachment(f"{invoice_no}.pdf", pdf_bytes)] if pdf_bytes else None

    return await send_email(
        to,
        f"Invoice {invoice_no}: {plan_display}",
        html,
        attachments=attachments,
    )


async def send_ticket_confirmation_email(
    to: str,
    name: str,
    ticket_id: str,
    topic: str,
    description: str,
    next_steps: str,
) -> bool:
    """Confirmation sent for both the authenticated support-ticket flow
    (issues.py) and the dashboard's Report an Issue card (web_dashboard.py) —
    same template, only the topic/next_steps text differs per category."""
    greeting = _greeting(name)

    body = f"""
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:700;color:#FF4D00;letter-spacing:0.14em;text-transform:uppercase;">{greeting}</p>
        <h1 class="title" style="margin:0 0 12px;font-family:Arial,Helvetica,sans-serif;font-size:28px;font-weight:600;line-height:1.2;color:#1a1a1a;">Report <span style="color:#FF4D00;">received</span></h1>
        <p style="margin:0 0 32px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#666666;line-height:1.7;">We received your report and have assigned it a ticket ID.</p>

        <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%" style="background-color:#f9f9f9;border:1px solid #eeeeee;border-radius:8px;">
          <tr><td style="padding:16px;">
            <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%">
              <tr>
                <td style="padding:6px 12px 6px 0;font-family:Arial,Helvetica,sans-serif;color:#888888;font-size:12px;width:110px;vertical-align:top;">TICKET ID</td>
                <td style="padding:6px 0;font-family:'Courier New',Courier,monospace;font-weight:bold;color:#FF4D00;font-size:15px;">{ticket_id}</td>
              </tr>
              <tr>
                <td style="padding:6px 12px 6px 0;font-family:Arial,Helvetica,sans-serif;color:#888888;font-size:12px;vertical-align:top;">TOPIC</td>
                <td style="padding:6px 0;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#1a1a1a;">{topic}</td>
              </tr>
              <tr>
                <td style="padding:6px 12px 6px 0;font-family:Arial,Helvetica,sans-serif;color:#888888;font-size:12px;vertical-align:top;">YOUR MESSAGE</td>
                <td style="padding:6px 0;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#444444;">{description}</td>
              </tr>
            </table>
          </td></tr>
        </table>

        <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%" style="margin-top:16px;background-color:#fff8f5;border-left:3px solid #FF4D00;">
          <tr><td style="padding:12px 16px;">
            <p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-weight:bold;font-size:13px;color:#FF4D00;">What happens next</p>
            <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#555555;line-height:1.6;">{next_steps}</p>
          </td></tr>
        </table>
    """

    footer_lines = [
        f'Keep your ticket ID <strong style="color:#666666;">{ticket_id}</strong> for any follow-up. Reply to this email if you have more details to add.',
    ]

    return await send_email(
        to,
        f"[Orieon Support] Ticket {ticket_id} — {topic}",
        _simple_base(f"Ticket {ticket_id} — Orieon Support", body, footer_lines,
                      [("Privacy", "/privacy"), ("Help", "/help")]),
    )
