"""Email service — Gmail SMTP primary, Resend fallback."""

import httpx
import logging
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from .config import settings

_log = logging.getLogger("orieon.email")

LOGO_URL = "https://orieon.in/logo.png"
SITE_URL = "https://orieon.in"

_BRAND  = "#FF4D00"
_RED    = "#dc2626"
_RED_L  = "#fee2e2"
_GREEN  = "#16a34a"
_GREEN_L = "#dcfce7"


_CSS = """
  body,table,td,a{-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;}
  table,td{mso-table-lspace:0pt;mso-table-rspace:0pt;}
  img{-ms-interpolation-mode:bicubic;border:0;outline:none;text-decoration:none;}
  body{margin:0!important;padding:0!important;width:100%!important;background-color:#f2f2f2;}
  @media only screen and (max-width:600px){
    .email-container{width:100%!important;max-width:100%!important;}
    .mob-pad{padding:20px 16px!important;}
    .mob-body{padding:20px 16px!important;}
    .mob-footer{padding:16px!important;}
    .h1{font-size:24px!important;line-height:1.3!important;}
    .amount{font-size:20px!important;}
    .col-left,.col-right{display:block!important;width:100%!important;padding:20px 16px!important;border-left:none!important;border-bottom:1px solid #f0f0f0!important;box-sizing:border-box!important;}
    .feat-td{display:block!important;width:100%!important;box-sizing:border-box!important;}
    .mob-btn{width:100%!important;text-align:center!important;box-sizing:border-box!important;}
    .mob-code{font-size:28px!important;letter-spacing:6px!important;}
    .mob-hide{display:none!important;}
  }
"""

def _link(url: str, text: str, color: str = "#f05a22") -> str:
    """Gmail-safe link — wraps text in span so Gmail can't override the color."""
    return f'<a href="{url}" style="color:{color};text-decoration:none;"><span style="color:{color};text-decoration:none;">{text}</span></a>'

def _base(title: str, left_html: str, right_html: str, footer_note: str = "") -> str:
    note = footer_note or "&#128274; Didn't request this? You can safely ignore this email."

    if right_html:
        body = f"""
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">
        <tr>
          <td class="col-left" style="width:54%;padding:32px 24px 32px 40px;vertical-align:top;">{left_html}</td>
          <td class="col-right" style="width:46%;padding:32px 28px 32px 24px;vertical-align:top;border-left:1px solid #f0f0f0;">{right_html}</td>
        </tr>
      </table>"""
    else:
        body = f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td class="mob-body" style="padding:28px 32px;">{left_html}</td></tr></table>'

    return f"""<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style type="text/css">{_CSS}</style>
</head>
<body style="margin:0;padding:0;background-color:#f2f2f2;">
<table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%" style="background-color:#f2f2f2;">
  <tr><td align="center" style="padding:40px 16px;">
    <table role="presentation" class="email-container" cellspacing="0" cellpadding="0" border="0" width="100%" style="max-width:600px;background-color:#ffffff;border-radius:6px;border:1px solid #e4e4e4;">

      <!-- STRIPE -->
      <tr><td style="height:4px;background-color:#f05a22;border-radius:6px 6px 0 0;font-size:0;line-height:0;">&nbsp;</td></tr>

      <!-- HEADER -->
      <tr><td class="mob-pad" align="center" style="padding:28px 32px 20px;border-bottom:1px solid #eeeeee;">
        <table role="presentation" cellspacing="0" cellpadding="0" border="0" align="center"><tr>
          <td align="center" style="background-color:#000000;padding:5px;border-radius:30px;">
            <img src="{LOGO_URL}" alt="Orieon" width="52" height="52" style="display:block;border:0;outline:none;text-decoration:none;border-radius:25px;" />
          </td>
        </tr></table>
        <p style="margin:10px 0 2px;font-family:Georgia,'Times New Roman',Times,serif;font-size:20px;color:#1a1a1a;">Orieon</p>
        <p style="margin:0;font-family:'Courier New',Courier,monospace;font-size:10px;color:#aaaaaa;letter-spacing:0.16em;text-transform:uppercase;">Offline AI Video Player</p>
      </td></tr>

      <!-- BODY -->
      <tr><td>{body}</td></tr>

      <!-- FOOTER -->
      <tr><td class="mob-footer" style="padding:16px 32px 24px;background-color:#fafafa;border-top:1px solid #eeeeee;border-radius:0 0 6px 6px;">
        <p style="margin:0 0 10px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;line-height:1.7;">{note}</p>
        <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#cccccc;line-height:2;">
          {_link(SITE_URL, "orieon.in", "#f05a22")}
          &nbsp;&middot;&nbsp;{_link(SITE_URL+"/privacy", "Privacy Policy", "#cccccc")}
          &nbsp;&middot;&nbsp;{_link(SITE_URL+"/terms", "Terms", "#cccccc")}
          &nbsp;&middot;&nbsp;{_link(SITE_URL+"/help", "Help Center", "#cccccc")}
                  </p>
      </td></tr>

    </table>
  </td></tr>
</table>
</body>
</html>"""


# ── Transport ──────────────────────────────────────────────────────────────────

def _send_gmail_smtp(to: str, subject: str, html: str) -> bool:
    """Send via Gmail SMTP using app password. Runs in a thread (blocking)."""
    if not settings.GMAIL_USER or not settings.GMAIL_APP_PASSWORD:
        return False
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = settings.FROM_EMAIL
        msg["To"] = to
        msg.attach(MIMEText(html, "html", "utf-8"))
        ctx = ssl.create_default_context()
        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.login(settings.GMAIL_USER, settings.GMAIL_APP_PASSWORD)
            server.sendmail(settings.GMAIL_USER, to, msg.as_string())
        _log.info(f"[email] sent via Gmail SMTP → {to} | {subject}")
        return True
    except Exception as e:
        _log.warning(f"Gmail SMTP failed → {e}")
        return False


async def _send_resend(to: str, subject: str, html: str) -> bool:
    """Fallback: send via Resend API."""
    if not settings.RESEND_API_KEY:
        return False
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {settings.RESEND_API_KEY}", "Content-Type": "application/json"},
                json={"from": settings.FROM_EMAIL, "to": [to], "subject": subject, "html": html},
                timeout=10.0,
            )
            ok = resp.status_code == 200
        if ok:
            _log.info(f"[email] sent via Resend fallback → {to} | {subject}")
        return ok
    except Exception as e:
        _log.warning(f"Resend fallback failed → {e}")
        return False


async def send_email(to: str, subject: str, html: str) -> bool:
    if not settings.ENABLE_EMAIL_SENDING:
        _log.info(f"[dry-run] Email suppressed → {to} | {subject}")
        return True

    # Try Gmail SMTP first (500/day free via relay)
    import asyncio
    loop = asyncio.get_event_loop()
    ok = await loop.run_in_executor(None, _send_gmail_smtp, to, subject, html)
    if ok:
        return True

    # Fallback to Resend (100/day)
    _log.warning(f"Gmail SMTP failed, falling back to Resend for → {to}")
    return await _send_resend(to, subject, html)


# ── Emails ─────────────────────────────────────────────────────────────────────

async def send_verification_email(to: str, code: str, name: str = "") -> bool:
    first = name.split()[0] if name else ""
    greeting = f"Hi {first}," if first else "Hi there,"

    left = f"""
      <p style="margin:0 0 6px;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;letter-spacing:0.18em;text-transform:uppercase;">{greeting}</p>
      <h1 class="h1" style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:30px;font-weight:400;color:#1a1a1a;line-height:1.2;">Verify your <em style="color:#f05a22;">email</em></h1>
      <p style="margin:0 0 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        Thanks for creating an Orieon account. Enter this code in the app to verify your email.
      </p>
      <div style="background:#fff9f7;border:1.5px solid #fdd5c0;border-radius:6px;padding:24px 20px;text-align:center;margin-bottom:16px;">
        <div style="font-family:'Courier New',Courier,monospace;font-size:10px;font-weight:700;color:#f05a22;text-transform:uppercase;letter-spacing:0.18em;margin-bottom:14px;">Your verification code</div>
        <div class="mob-code" style="font-family:'Courier New',Courier,monospace;font-size:34px;font-weight:700;letter-spacing:10px;color:#1a1a1a;">{code}</div>
      </div>
      <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;text-align:center;">Expires in <strong style="color:#555555;">30 minutes</strong>.</p>
    """

    right = f"""
      <p style="margin:0 0 14px;font-family:Georgia,'Times New Roman',Times,serif;font-size:14px;color:#1a1a1a;">Why verify?</p>
      <ul style="margin:0;padding:0;list-style:none;">
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Secure your account</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Enable password recovery</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Activate your free trial</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;">&bull;&nbsp; Receive license keys &amp; updates</li>
      </ul>
      <div style="margin-top:22px;background:#fff9f7;border:1px solid #fdd5c0;border-radius:5px;padding:14px 16px;">
        <div style="font-family:'Courier New',Courier,monospace;font-size:10px;font-weight:700;color:#f05a22;text-transform:uppercase;letter-spacing:0.14em;margin-bottom:4px;">Need help?</div>
        <div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#888888;line-height:1.5;">Email us at {_link("mailto:hello@orieon.in", "hello@orieon.in")}</div>
      </div>
    """

    return await send_email(
        to,
        f"{code}: your Orieon verification code",
        _base("Verify your Orieon account", left, right,
              "You received this because someone created an Orieon account with your email. If that wasn't you, ignore this."),
    )


async def send_password_reset_email(to: str, code: str) -> bool:
    left = f"""
      <p style="margin:0 0 6px;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;letter-spacing:0.18em;text-transform:uppercase;">Hi there,</p>
      <h1 class="h1" style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:30px;font-weight:400;color:#1a1a1a;line-height:1.2;">Reset your <em style="color:#f05a22;">password</em></h1>
      <p style="margin:0 0 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        We received a request to reset your Orieon password. Enter this code in the app to continue.
      </p>
      <div style="background:#fff9f7;border:1.5px solid #fdd5c0;border-radius:6px;padding:24px 20px;text-align:center;margin-bottom:16px;">
        <div style="font-family:'Courier New',Courier,monospace;font-size:10px;font-weight:700;color:#f05a22;text-transform:uppercase;letter-spacing:0.18em;margin-bottom:14px;">Reset code</div>
        <div style="font-family:'Courier New',Courier,monospace;font-size:34px;font-weight:700;letter-spacing:10px;color:#c2410c;">{code}</div>
      </div>
      <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;text-align:center;">Expires in <strong style="color:#555555;">10 minutes</strong>.</p>
    """

    right = """
      <div style="background:#fee2e2;border:1px solid #fca5a5;border-radius:5px;padding:14px 16px;margin-bottom:18px;">
        <div style="font-family:Georgia,'Times New Roman',Times,serif;font-size:13px;color:#dc2626;margin-bottom:4px;">Didn't request this?</div>
        <div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#dc2626;line-height:1.5;">Your account is safe. No changes have been made.</div>
      </div>
      <p style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:14px;color:#1a1a1a;">Security tips</p>
      <ul style="margin:0;padding:0;list-style:none;">
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Use a strong unique password</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Never share your code</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;">&bull;&nbsp; Code expires in 10 min</li>
      </ul>
    """

    return await send_email(
        to,
        "Reset your Orieon password",
        _base("Reset your password", left, right,
              "If you didn't request this, your account is safe. No changes have been made."),
    )


async def send_password_reset_link(to: str, reset_url: str) -> bool:
    left = f"""
      <p style="margin:0 0 6px;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;letter-spacing:0.18em;text-transform:uppercase;">Hi there,</p>
      <h1 class="h1" style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:30px;font-weight:400;color:#1a1a1a;line-height:1.2;">Reset your <em style="color:#f05a22;">password</em></h1>
      <p style="margin:0 0 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        Click the button below to set a new password for your Orieon account.
      </p>
      <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%"><tr>
        <td align="center" style="background-color:#f05a22;border-radius:5px;">
          <a href="{reset_url}" style="display:inline-block;padding:14px 40px;font-family:Arial,Helvetica,sans-serif;font-size:13px;font-weight:bold;color:#ffffff;text-decoration:none;letter-spacing:0.06em;"><span style="color:#ffffff;text-decoration:none;">Reset Password &rarr;</span></a>
        </td>
      </tr></table>
      <p style="margin:14px 0 4px;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-align:center;">Or copy this link:</p>
      <p style="margin:0;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;text-align:center;word-break:break-all;">{reset_url}</p>
      <p style="margin:14px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;text-align:center;">Expires in <strong style="color:#555555;">10 minutes</strong>.</p>
    """

    right = """
      <div style="background:#fee2e2;border:1px solid #fca5a5;border-radius:5px;padding:14px 16px;margin-bottom:18px;">
        <div style="font-family:Georgia,'Times New Roman',Times,serif;font-size:13px;color:#dc2626;margin-bottom:4px;">Didn't request this?</div>
        <div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#dc2626;line-height:1.5;">Your account is safe and your password won't change.</div>
      </div>
      <p style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:14px;color:#1a1a1a;">Security tips</p>
      <ul style="margin:0;padding:0;list-style:none;">
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Use a strong unique password</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Never share your reset link</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;">&bull;&nbsp; Link expires in 10 min</li>
      </ul>
    """

    return await send_email(
        to,
        "Reset your Orieon password",
        _base("Reset your password", left, right,
              "If you didn't request this, you can safely ignore this email. Your password won't change."),
    )


async def send_waitlist_email(to: str, platform: str) -> bool:
    platform_label = "macOS" if platform == "macos" else "Linux"

    left = f"""
      <p style="margin:0 0 6px;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;letter-spacing:0.18em;text-transform:uppercase;">Hey there,</p>
      <h1 class="h1" style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:30px;font-weight:400;color:#1a1a1a;line-height:1.2;">You're on the <em style="color:#f05a22;">{platform_label}</em> waitlist!</h1>
      <p style="margin:0 0 16px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        Thanks for your interest in Orieon for <strong style="color:#1a1a1a;">{platform_label}</strong> — that genuinely means a lot. {platform_label} support is on our roadmap and your sign-up helps us prioritise it faster.
      </p>
      <p style="margin:0 0 24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        The moment {platform_label} support goes live, you'll be the first to know — direct email with the download link, before anyone else.
      </p>
      <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%"><tr>
        <td align="center" style="background-color:#f05a22;border-radius:5px;">
          <a href="{SITE_URL}/downloads" style="display:inline-block;padding:14px 40px;font-family:Arial,Helvetica,sans-serif;font-size:13px;font-weight:bold;color:#ffffff;text-decoration:none;letter-spacing:0.06em;"><span style="color:#ffffff;text-decoration:none;">View Downloads &rarr;</span></a>
        </td>
      </tr></table>
    """

    right = f"""
      <p style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:14px;color:#1a1a1a;">While you wait</p>
      <div style="background:#fff9f7;border:1px solid #fdd5c0;border-radius:5px;padding:14px 16px;margin-bottom:16px;">
        <div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#555555;line-height:1.6;">
          If you have access to a <strong style="color:#1a1a1a;">Windows machine</strong>, Orieon is fully available right now — free during beta with all AI features included.
        </div>
      </div>
      <ul style="margin:0;padding:0;list-style:none;">
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Real-time transcription</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; 99 languages via Whisper AI</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Fully offline &amp; private</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;">&bull;&nbsp; GPU accelerated (CUDA)</li>
      </ul>
    """

    return await send_email(
        to,
        f"You're on the Orieon {platform_label} waitlist",
        _base(f"Orieon for {platform_label} — waitlist confirmed", left, right,
              f"You received this because you signed up for the Orieon {platform_label} waitlist at orieon.in."),
    )


async def send_contact_email(sender_name: str, sender_email: str, message: str) -> bool:
    import smtplib
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText

    gmail_user = "anurag.bheemani.build@gmail.com"
    gmail_app_password = "hjsa vjue iueo xabt"

    left = f"""
      <p style="margin:0 0 16px;font-size:14px;color:#555;">A message was sent via the Orieon contact form.</p>
      <div style="border:1px solid #e8e8e8;border-radius:10px;overflow:hidden;margin-bottom:20px;">
        <div style="background:#fafafa;padding:10px 16px;font-size:10px;font-weight:700;color:#bbb;text-transform:uppercase;letter-spacing:.08em;border-bottom:1px solid #f2f2f2;">From</div>
        <div style="padding:14px 16px;border-bottom:1px solid #f2f2f2;">
          <div style="font-size:14px;font-weight:700;color:#111;">{sender_name}</div>
          <div style="font-size:13px;color:#FF4D00;margin-top:3px;">{sender_email}</div>
        </div>
        <div style="background:#fafafa;padding:10px 16px;font-size:10px;font-weight:700;color:#bbb;text-transform:uppercase;letter-spacing:.08em;border-bottom:1px solid #f2f2f2;">Message</div>
        <div style="padding:16px;font-size:14px;color:#555;line-height:1.75;white-space:pre-wrap;">{message}</div>
      </div>
      <p style="margin:0;font-size:12px;color:#aaa;">Reply to this email to respond directly to {sender_name}.</p>
    """

    html = _base("New contact message", left, "",
                 f"Reply-To: {sender_name} &lt;{sender_email}&gt;")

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
    ram_gb = f"{round(ram_mb / 1024, 1)} GB" if ram_mb else "Unknown"
    device_label = device_name or "New Device"
    login_time = datetime.now(timezone.utc).strftime("%d %b %Y, %I:%M %p UTC")
    account_url = f"{SITE_URL}/api/auth/account?email={quote(to)}"

    dots = "".join(
        f'<span style="display:inline-block;width:9px;height:9px;border-radius:50%;background:{"#FF4D00" if i < devices_used else "#e0e0e0"};margin-right:3px;"></span>'
        for i in range(devices_limit)
    )

    devices_list_html = ""
    if all_devices:
        rows_html = ""
        for i, d in enumerate(all_devices):
            dname = d.get("name") or "Unnamed device"
            is_new = d.get("is_new", False)
            badge = ' <span style="display:inline-block;padding:2px 6px;background:#dcfce7;color:#16a34a;font-size:9px;font-weight:700;border-radius:8px;">NEW</span>' if is_new else ""
            specs = " &middot; ".join(filter(None, [d.get("cpu",""), d.get("gpu",""),
                       f"{round(d.get('ram_mb',0)/1024,1)} GB" if d.get("ram_mb") else ""]))
            bg = "#fff8f5" if is_new else "#fff"
            border = "" if i == len(all_devices) - 1 else "border-bottom:1px solid #f2f2f2;"
            rows_html += f"""
              <tr style="background:{bg};">
                <td style="padding:9px 14px;{border}">
                  <div style="font-family:Georgia,'Times New Roman',Times,serif;font-size:12px;color:#1a1a1a;">{dname}{badge}</div>
                  <div style="font-family:Arial,Helvetica,sans-serif;font-size:10px;color:#aaaaaa;margin-top:2px;">{specs}</div>
                </td>
                <td style="padding:9px 14px;text-align:right;vertical-align:top;{border}">
                  <div style="font-family:'Courier New',Courier,monospace;font-size:11px;color:#aaaaaa;">{d.get("last_ip","")}</div>
                  <div style="font-family:Arial,Helvetica,sans-serif;font-size:10px;color:#cccccc;margin-top:2px;">{d.get("last_seen","")}</div>
                </td>
              </tr>"""
        devices_list_html = f"""
          <div style="border:1px solid #eeeeee;border-radius:6px;overflow:hidden;">
            <div style="background:#fafafa;padding:9px 14px;font-family:'Courier New',Courier,monospace;font-size:10px;font-weight:700;color:#bbbbbb;text-transform:uppercase;letter-spacing:0.10em;border-bottom:1px solid #f2f2f2;">All Registered Devices</div>
            <table style="width:100%;border-collapse:collapse;">{rows_html}</table>
          </div>"""

    left = f"""
      <p style="margin:0 0 6px;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;letter-spacing:0.18em;text-transform:uppercase;">{greeting}</p>
      <h1 class="h1" style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:26px;font-weight:400;color:#1a1a1a;line-height:1.2;">New device <em style="color:#f05a22;">signed in</em></h1>
      <p style="margin:0 0 20px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        A new device just signed into your Orieon account. If this wasn't you, secure your account immediately.
      </p>
      <div style="border:1px solid #eeeeee;border-radius:6px;overflow:hidden;">
        <div style="background:#fff9f7;padding:12px 16px;border-bottom:1px solid #fdd5c0;">
          <div style="font-family:'Courier New',Courier,monospace;font-size:10px;font-weight:700;color:#f05a22;text-transform:uppercase;letter-spacing:0.14em;margin-bottom:4px;">Current Login</div>
          <div style="font-family:Georgia,'Times New Roman',Times,serif;font-size:16px;color:#1a1a1a;">{device_label}</div>
        </div>
        <table style="width:100%;border-collapse:collapse;">
          <tr><td style="padding:8px 16px;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;border-bottom:1px solid #f5f5f5;width:42%;">Login time</td><td style="padding:8px 16px;font-family:'Courier New',Courier,monospace;font-size:12px;color:#333333;text-align:right;border-bottom:1px solid #f5f5f5;">{login_time}</td></tr>
          <tr><td style="padding:8px 16px;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;border-bottom:1px solid #f5f5f5;">Location</td><td style="padding:8px 16px;font-family:'Courier New',Courier,monospace;font-size:12px;color:#333333;text-align:right;border-bottom:1px solid #f5f5f5;">{location}</td></tr>
          <tr><td style="padding:8px 16px;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;border-bottom:1px solid #f5f5f5;">IP Address</td><td style="padding:8px 16px;font-family:'Courier New',Courier,monospace;font-size:12px;color:#333333;text-align:right;border-bottom:1px solid #f5f5f5;">{ip}</td></tr>
          <tr><td style="padding:8px 16px;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;border-bottom:1px solid #f5f5f5;">CPU</td><td style="padding:8px 16px;font-family:'Courier New',Courier,monospace;font-size:12px;color:#333333;text-align:right;border-bottom:1px solid #f5f5f5;">{cpu}</td></tr>
          <tr><td style="padding:8px 16px;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;border-bottom:1px solid #f5f5f5;">GPU</td><td style="padding:8px 16px;font-family:'Courier New',Courier,monospace;font-size:12px;color:#333333;text-align:right;border-bottom:1px solid #f5f5f5;">{gpu}</td></tr>
          <tr><td style="padding:8px 16px;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#aaaaaa;">RAM</td><td style="padding:8px 16px;font-family:'Courier New',Courier,monospace;font-size:12px;color:#333333;text-align:right;">{ram_gb}</td></tr>
        </table>
      </div>
    """

    right = f"""
      <div style="background:#fff0f0;border:1px solid #fca5a5;border-radius:6px;padding:14px 16px;margin-bottom:16px;">
        <div style="font-family:Georgia,'Times New Roman',Times,serif;font-size:13px;font-weight:400;color:#dc2626;margin-bottom:4px;"><em>Wasn't you?</em></div>
        <div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#dc2626;line-height:1.6;">Change your password immediately to block access from this device.</div>
      </div>
      <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%"><tr>
        <td align="center" style="background-color:#f05a22;border-radius:5px;">
          <a href="{account_url}" style="display:inline-block;padding:13px 28px;font-family:Arial,Helvetica,sans-serif;font-size:13px;font-weight:700;color:#ffffff;text-decoration:none;border-radius:5px;"><span style="color:#ffffff;text-decoration:none;">Secure My Account</span></a>
        </td>
      </tr></table>
      <div style="margin-top:20px;">
        <div style="font-family:'Courier New',Courier,monospace;font-size:10px;color:#bbbbbb;text-transform:uppercase;letter-spacing:0.12em;margin-bottom:6px;">Device slots &nbsp;<strong style="color:#f05a22;">{devices_used} / {devices_limit}</strong></div>
        <div style="margin-bottom:16px;">{dots}</div>
        {devices_list_html}
      </div>
    """

    return await send_email(
        to,
        f"New device signed in: {device_label}",
        _base("New device login detected", left, right,
              f"Sent because a new device accessed your Orieon account on {login_time}."),
    )


async def send_free_trial_code_email(to: str, code: str, name: str = "", trial_months: int = 1) -> bool:
    first = name.split()[0] if name else ""
    greeting = f"Hi {first}," if first else "Hi there,"
    months_s = f"{trial_months} month{'s' if trial_months != 1 else ''}"

    features = [
        ("Auto Transcription",    "99 languages via Whisper AI"),
        ("Translation",           "21 languages, fully offline"),
        ("Orin AI Search",        "Ask anything, get timestamps"),
        ("Smart Summarization",   "Key points &amp; timestamps"),
        ("GPU Accelerated",       "CUDA &middot; 5&ndash;10&times; faster"),
        ("Offline &amp; Private", "Nothing leaves your machine"),
        ("Smart Video Player",    "Playlist, favourites, resume"),
        ("Playlist &amp; Library","Drag-to-reorder, folder import"),
    ]

    feat_rows = ""
    for i in range(0, len(features), 2):
        a_t, a_d = features[i]
        b_t, b_d = features[i+1] if i+1 < len(features) else ("", "")
        b_cell = f'<td class="feat-grid-cell" style="width:50%;padding:3px;vertical-align:top;"><div style="background:#fff9f7;border:1px solid #fdd5c0;border-radius:6px;padding:9px 11px;"><div style="font-family:Georgia,\'Times New Roman\',Times,serif;font-size:11px;color:#1a1a1a;">{b_t}</div><div style="font-family:Arial,Helvetica,sans-serif;font-size:10px;color:#aaaaaa;margin-top:2px;line-height:1.4;">{b_d}</div></div></td>' if b_t else '<td style="width:50%;padding:3px;"></td>'
        feat_rows += f'<tr><td class="feat-grid-cell" style="width:50%;padding:3px;vertical-align:top;"><div style="background:#fff9f7;border:1px solid #fdd5c0;border-radius:6px;padding:9px 11px;"><div style="font-family:Georgia,\'Times New Roman\',Times,serif;font-size:11px;color:#1a1a1a;">{a_t}</div><div style="font-family:Arial,Helvetica,sans-serif;font-size:10px;color:#aaaaaa;margin-top:2px;line-height:1.4;">{a_d}</div></div></td>{b_cell}</tr>'

    feat_grid = f'<table role="presentation" class="feat-grid" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin-bottom:22px;">{feat_rows}</table>'

    left = f"""
      <p style="margin:0 0 6px;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;letter-spacing:0.18em;text-transform:uppercase;">{greeting}</p>
      <h1 class="h1" style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:28px;font-weight:400;color:#1a1a1a;line-height:1.2;">
        Your {trial_months}-month Orieon Pro<br>
        <em style="color:#f05a22;">free trial</em> is ready!
      </h1>
      <p style="margin:0 0 22px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        You now have full access to all Pro features — completely free for <strong style="color:#f05a22;">{months_s}</strong>.
      </p>
      <div style="background:#fff9f7;border:1.5px solid #fdd5c0;border-radius:6px;margin-bottom:14px;padding:18px 20px 14px;">
        <div style="font-family:'Courier New',Courier,monospace;font-size:10px;font-weight:700;color:#f05a22;text-transform:uppercase;letter-spacing:0.16em;margin-bottom:12px;text-align:center;">Your Activation Code</div>
        <div style="font-family:'Courier New',Courier,monospace;font-size:15px;font-weight:700;letter-spacing:2.5px;color:#f05a22;text-align:center;word-break:break-all;line-height:1.7;">{code}</div>
      </div>
      <ul style="margin:0;padding:0;list-style:none;">
        <li style="padding:2px 0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;">&bull;&nbsp; One-time use</li>
        <li style="padding:2px 0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;">&bull;&nbsp; Tied to your account</li>
        <li style="padding:2px 0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;">&bull;&nbsp; Open the Orieon app to enter it</li>
      </ul>
    """

    right = f"""
      <p style="margin:0 0 14px;font-family:Georgia,'Times New Roman',Times,serif;font-size:13px;font-weight:400;color:#1a1a1a;">
        What you get with <em style="color:#f05a22;">Orieon Pro</em>
      </p>
      {feat_grid}
      <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%"><tr>
        <td align="center" style="background-color:#f05a22;border-radius:5px;">
          <a href="{SITE_URL}/downloads" style="display:inline-block;padding:13px 28px;font-family:Arial,Helvetica,sans-serif;font-size:13px;font-weight:700;color:#ffffff;text-decoration:none;border-radius:5px;"><span style="color:#ffffff;text-decoration:none;">Download Orieon</span></a>
        </td>
      </tr></table>
      <p style="margin:12px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#bbbbbb;text-align:center;line-height:1.5;">
        Enter the code in the Orieon app when prompted<br>to start your Pro experience.
      </p>
    """

    return await send_email(
        to,
        f"Your {trial_months}-Month Orieon Pro Free Trial is Ready!",
        _base("Your Orieon Pro free trial is ready", left, right),
    )


async def send_welcome_trial_email(to: str, name: str, trial_months: int, expires_at: str) -> bool:
    first = name.split()[0] if name else ""
    greeting = f"Hi {first}," if first else "Hi there,"
    try:
        from datetime import datetime as _dt
        exp = _dt.fromisoformat(expires_at.replace("Z", "+00:00"))
        exp_fmt = exp.strftime("%d %b %Y")
    except Exception:
        exp_fmt = expires_at[:10]

    left = f"""
      <p style="margin:0 0 6px;font-family:'Courier New',Courier,monospace;font-size:11px;color:#f05a22;letter-spacing:0.18em;text-transform:uppercase;">{greeting}</p>
      <h1 class="h1" style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:30px;font-weight:400;color:#1a1a1a;line-height:1.2;">Welcome to <em style="color:#f05a22;">Orieon!</em></h1>
      <p style="margin:0 0 20px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#777777;line-height:1.7;">
        Your email is verified and your account is all set. You're now on a free trial with full Pro access.
      </p>
      <div style="background:#fff9f7;border:1.5px solid #fdd5c0;border-radius:6px;padding:18px 20px;margin-bottom:20px;">
        <div style="font-family:'Courier New',Courier,monospace;font-size:10px;font-weight:700;color:#f05a22;text-transform:uppercase;letter-spacing:0.14em;margin-bottom:10px;">Free Trial Active</div>
        <div style="font-family:Georgia,'Times New Roman',Times,serif;font-size:24px;color:#1a1a1a;">{trial_months} month{'s' if trial_months != 1 else ''} <em style="color:#f05a22;">free</em></div>
        <div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#888888;margin-top:4px;">Valid until <strong style="color:#555555;">{exp_fmt}</strong></div>
      </div>
      <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%"><tr>
        <td align="center" style="background-color:#f05a22;border-radius:5px;">
          <a href="{SITE_URL}/downloads" style="display:inline-block;padding:14px 40px;font-family:Arial,Helvetica,sans-serif;font-size:13px;font-weight:bold;color:#ffffff;text-decoration:none;letter-spacing:0.06em;"><span style="color:#ffffff;text-decoration:none;">Download Orieon &rarr;</span></a>
        </td>
      </tr></table>
    """

    right = """
      <p style="margin:0 0 12px;font-family:Georgia,'Times New Roman',Times,serif;font-size:14px;color:#1a1a1a;">What's included</p>
      <ul style="margin:0;padding:0;list-style:none;">
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Auto Transcription (99 languages)</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Translation (21 languages, offline)</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Orin AI Search</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; Smart Summarization</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;border-bottom:1px solid #f2f2f2;">&bull;&nbsp; GPU Accelerated (CUDA)</li>
        <li style="padding:7px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#666666;">&bull;&nbsp; Fully offline &amp; private</li>
      </ul>
      <div style="margin-top:18px;background:#fff9f7;border:1px solid #fdd5c0;border-radius:5px;padding:12px 14px;">
        <div style="font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#888888;line-height:1.6;">After your trial, subscribe to keep Pro access. No action needed right now.</div>
      </div>
    """

    return await send_email(
        to,
        "Welcome to Orieon — your free trial is active",
        _base("Welcome to Orieon", left, right,
              "You received this because you created an Orieon account. Check spam if you don't see future emails."),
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
) -> bool:
    from datetime import datetime, timezone
    import hashlib

    first = name.split()[0] if name else ""
    tier_display = tier.replace("_", " ").title()
    plan_display = plan_name or f"Orieon {tier_display}"

    now_utc = datetime.now(timezone.utc)
    try:
        from datetime import datetime as _dt
        exp = _dt.fromisoformat(expires_at.replace("Z", "+00:00"))
        exp_fmt = exp.strftime("%d %b %Y")
    except Exception:
        exp_fmt = expires_at[:10]

    invoice_date = now_utc.strftime("%d %b %Y")
    if invoice_number:
        invoice_no = invoice_number
    else:
        hash_suffix = hashlib.sha256((payment_id or to).encode()).hexdigest()[:5].upper()
        invoice_no = f"INV-{now_utc.strftime('%Y%m')}-{hash_suffix}"

    txn_display = payment_id or "N/A"
    amount_display = amount or "N/A"

    method_row = f"""
              <tr>
                <td style="padding:13px 0;border-bottom:1px solid #f2f2f2;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-transform:uppercase;letter-spacing:0.08em;">Payment</td>
                <td style="padding:13px 0;border-bottom:1px solid #f2f2f2;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#333333;text-align:right;">{payment_method}</td>
              </tr>""" if payment_method else ""

    country_row = f"""
              <tr>
                <td style="padding:13px 0;border-bottom:1px solid #f2f2f2;font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#aaaaaa;text-transform:uppercase;letter-spacing:0.08em;">Country</td>
                <td style="padding:13px 0;border-bottom:1px solid #f2f2f2;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#333333;text-align:right;">{buyer_country}</td>
              </tr>""" if buyer_country else ""

    html = f"""<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Invoice {invoice_no}: {plan_display}</title>
  <style type="text/css">
    body, table, td, a {{ -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }}
    table, td {{ mso-table-lspace: 0pt; mso-table-rspace: 0pt; }}
    img {{ -ms-interpolation-mode: bicubic; border: 0; outline: none; text-decoration: none; }}
    body {{ margin: 0 !important; padding: 0 !important; width: 100% !important; background-color: #f2f2f2; }}
    @media only screen and (max-width: 600px) {{
      .email-container {{ width: 100% !important; max-width: 100% !important; }}
      .mob-pad {{ padding: 20px 16px !important; }}
      .mob-hero {{ padding: 24px 16px 0 !important; }}
      .mob-badge {{ padding: 16px 16px 0 !important; }}
      .mob-invoice {{ padding: 16px !important; }}
      .mob-cta {{ padding: 0 16px 28px !important; }}
      .mob-footer {{ padding: 16px !important; }}
      .h1 {{ font-size: 24px !important; line-height: 1.3 !important; }}
      .amount {{ font-size: 20px !important; }}
      .txn-id {{ font-size: 9px !important; word-break: break-all !important; }}
      .mob-code {{ font-size: 26px !important; letter-spacing: 5px !important; }}
      .mob-btn {{ width: 100% !important; text-align: center !important; box-sizing: border-box !important; }}
    }}
  </style>
</head>
<body style="margin:0; padding:0; background-color:#f2f2f2;">

<table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%" style="background-color:#f2f2f2;">
  <tr>
    <td align="center" style="padding:40px 16px;">

      <table role="presentation" class="email-container" cellspacing="0" cellpadding="0" border="0" width="100%" style="max-width:600px; background-color:#ffffff; border-radius:6px; border:1px solid #e4e4e4;">

        <!-- TOP STRIPE -->
        <tr>
          <td style="height:4px; background-color:#f05a22; border-radius:6px 6px 0 0; font-size:0; line-height:0;">&nbsp;</td>
        </tr>

        <!-- HEADER -->
        <tr>
          <td class="mob-pad" align="center" style="padding:36px 48px 28px; border-bottom:1px solid #eeeeee;">
            <table role="presentation" cellspacing="0" cellpadding="0" border="0" align="center">
              <tr>
                <td align="center" style="background-color:#000000;padding:5px;border-radius:30px;">
                  <img src="https://orieon.in/logo.png" alt="Orieon" width="52" height="52" style="display:block;border:0;outline:none;text-decoration:none;border-radius:25px;" />
                </td>
              </tr>
            </table>
            <p style="margin:12px 0 2px; font-family:Georgia,'Times New Roman',Times,serif; font-size:20px; color:#1a1a1a;">Orieon</p>
            <p style="margin:0; font-family:'Courier New',Courier,monospace; font-size:10px; color:#aaaaaa; letter-spacing:0.16em; text-transform:uppercase;">Offline AI Video Player</p>
          </td>
        </tr>

        <!-- HERO -->
        <tr>
          <td class="mob-hero" style="padding:40px 48px 0;">
            <p style="margin:0 0 6px; font-family:'Courier New',Courier,monospace; font-size:11px; color:#f05a22; letter-spacing:0.18em; text-transform:uppercase;">Hi {first},</p>
            <h1 class="h1" style="margin:0 0 12px; font-family:Georgia,'Times New Roman',Times,serif; font-size:34px; font-weight:400; color:#1a1a1a; line-height:1.2;">Payment <em style="color:#f05a22;">successful!</em></h1>
            <p style="margin:0; font-family:Arial,Helvetica,sans-serif; font-size:14px; color:#777777; line-height:1.7;">Your Orieon subscription is now active.<br/>Find your invoice details below.</p>
          </td>
        </tr>

        <!-- STATUS BADGE -->
        <tr>
          <td class="mob-badge" style="padding:24px 48px 0;">
            <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%">
              <tr>
                <td style="background-color:#f0faf3; border:1px solid #b6dfc2; border-radius:5px; padding:12px 18px;">
                  <p style="margin:0 0 2px; font-family:Arial,Helvetica,sans-serif; font-size:12px; font-weight:bold; color:#2d8a4e;">&#10003; &nbsp;Subscription Active</p>
                  <p style="margin:0; font-family:Arial,Helvetica,sans-serif; font-size:12px; color:#4caa6a;">You now have full Pro access until <strong>{exp_fmt}</strong></p>
                </td>
              </tr>
            </table>
          </td>
        </tr>

        <!-- INVOICE -->
        <tr>
          <td class="mob-invoice" style="padding:32px 48px;">

            <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%">
              <tr>
                <td style="padding-bottom:2px;">
                  <span style="font-family:'Courier New',Courier,monospace; font-size:10px; color:#aaaaaa; letter-spacing:0.16em; text-transform:uppercase;">Tax Invoice</span>
                </td>
                <td align="right" style="padding-bottom:2px;">
                  <span style="font-family:'Courier New',Courier,monospace; font-size:10px; color:#2d8a4e; background-color:#f0faf3; border:1px solid #b6dfc2; padding:3px 10px; border-radius:3px;">&#10003; PAID</span>
                </td>
              </tr>
              <tr>
                <td colspan="2" style="padding-bottom:20px;">
                  <span style="font-family:'Courier New',Courier,monospace; font-size:14px; color:#333333;">{invoice_no}</span>
                </td>
              </tr>
            </table>

            <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%">
              <tr><td style="height:1px; background-color:#eeeeee; font-size:0;">&nbsp;</td></tr>
            </table>

            <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%">
              <tr>
                <td style="padding:14px 0; border-bottom:1px solid #f2f2f2;">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#aaaaaa; text-transform:uppercase; letter-spacing:0.08em;">Plan</span>
                </td>
                <td align="right" style="padding:14px 0; border-bottom:1px solid #f2f2f2;">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:13px; color:#333333;">{plan_display}</span>
                </td>
              </tr>
              <tr>
                <td style="padding:18px 12px; border-bottom:1px solid #eeeeee; background-color:#fff9f7;">
                  <span style="font-family:Georgia,'Times New Roman',Times,serif; font-size:14px; color:#1a1a1a;">Total Paid</span>
                </td>
                <td align="right" style="padding:18px 12px; border-bottom:1px solid #eeeeee; background-color:#fff9f7;">
                  <span class="amount" style="font-family:Georgia,'Times New Roman',Times,serif; font-size:28px; color:#f05a22;">{amount_display}</span>
                </td>
              </tr>
              <tr>
                <td style="padding:13px 0; border-bottom:1px solid #f2f2f2;">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#aaaaaa; text-transform:uppercase; letter-spacing:0.08em;">Invoice Date</span>
                </td>
                <td align="right" style="padding:13px 0; border-bottom:1px solid #f2f2f2;">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:13px; color:#333333;">{invoice_date}</span>
                </td>
              </tr>
              <tr>
                <td style="padding:13px 0; border-bottom:1px solid #f2f2f2;">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#aaaaaa; text-transform:uppercase; letter-spacing:0.08em;">Valid Until</span>
                </td>
                <td align="right" style="padding:13px 0; border-bottom:1px solid #f2f2f2;">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:13px; color:#333333;">{exp_fmt}</span>
                </td>
              </tr>
              {method_row}
              {country_row}
              <tr>
                <td style="padding:13px 0 0; vertical-align:top;">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#aaaaaa; text-transform:uppercase; letter-spacing:0.08em;">Transaction ID</span>
                </td>
                <td class="txn-id" align="right" style="padding:13px 0 0; word-break:break-all;">
                  <span style="font-family:'Courier New',Courier,monospace; font-size:11px; color:#bbbbbb;">{txn_display}</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>

        <!-- CTA -->
        <tr>
          <td class="mob-cta" align="center" style="padding:0 48px 44px;">
            <table role="presentation" cellspacing="0" cellpadding="0" border="0">
              <tr>
                <td align="center" style="background-color:#f05a22; border-radius:5px;">
                  <a href="{SITE_URL}" target="_blank" style="display:inline-block; padding:14px 40px; font-family:Arial,Helvetica,sans-serif; font-size:13px; font-weight:bold; color:#ffffff; text-decoration:none; letter-spacing:0.06em;">Open Orieon &rarr;</a>
                </td>
              </tr>
            </table>
            <p style="margin:14px 0 0; font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#cccccc; line-height:1.6;">
              Computer-generated invoice &nbsp;&middot;&nbsp; No GST applicable &nbsp;&middot;&nbsp; Personal software subscription
            </p>
          </td>
        </tr>

        <!-- FOOTER -->
        <tr>
          <td class="mob-footer" style="padding:24px 48px; background-color:#fafafa; border-top:1px solid #eeeeee; border-radius:0 0 6px 6px;">
            <p style="margin:0 0 12px; font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#aaaaaa; line-height:1.7;">
              Keep this invoice for your records. For billing support, email <a href="mailto:hello@orieon.in" style="color:#f05a22; text-decoration:none;">hello@orieon.in</a>
            </p>
            <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%">
              <tr>
                <td>
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#cccccc;">
                    <a href="{SITE_URL}" style="color:#cccccc; text-decoration:none;">orieon.in</a> &nbsp;&middot;&nbsp;
                    <a href="{SITE_URL}/privacy" style="color:#cccccc; text-decoration:none;">Privacy Policy</a> &nbsp;&middot;&nbsp;
                    <a href="{SITE_URL}/terms" style="color:#cccccc; text-decoration:none;">Terms</a> &nbsp;&middot;&nbsp;
                    <a href="{SITE_URL}/help" style="color:#cccccc; text-decoration:none;">Help Center</a>
                  </span>
                </td>
                <td align="right">
                  <span style="font-family:Arial,Helvetica,sans-serif; font-size:11px; color:#dddddd;">&copy; 2026 Orieon</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>

      </table>

    </td>
  </tr>
</table>

</body>
</html>"""

    return await send_email(
        to,
        f"Invoice {invoice_no}: {plan_display}",
        html,
    )
