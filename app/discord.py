"""
Discord webhook alerts — one webhook URL per channel type.

Channels:
  #signups        — new user registrations
  #new-devices    — new device logins on existing accounts
  #subscriptions  — payments + license activations
  #alerts         — server errors, unhandled exceptions
  #reports        — user bug reports + support tickets
  #security       — brute force, tamper, user_mismatch, blocked devices
  #activity       — admin's own login / admin panel activity
"""

import asyncio
import logging
from datetime import datetime, timezone

import httpx
from sqlalchemy import select, func

_RETRY_DELAYS = (1, 3)  # seconds between attempts 1→2 and 2→3

from .config import settings

logger = logging.getLogger("orieon.discord")

# ── Colours ───────────────────────────────────────────────────────────────────
_GREEN  = 0x57F287
_BLUE   = 0x5865F2
_YELLOW = 0xFEE75C
_RED    = 0xED4245
_ORANGE = 0xFF6B35
_PURPLE = 0x9B59B6
_TEAL   = 0x1ABC9C
_GREY   = 0x99AAB5


# ── Core send ─────────────────────────────────────────────────────────────────

async def _send(webhook_url: str, payload: dict) -> bool:
    if not webhook_url:
        return False
    last_exc: Exception | None = None
    for attempt, delay in enumerate((*_RETRY_DELAYS, None), start=1):
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(webhook_url, json=payload)
            if resp.status_code in (200, 204):
                return True
            if resp.status_code == 429:
                # Rate limited — don't retry immediately
                logger.warning(f"Discord webhook rate-limited (429)")
                return False
            logger.warning(f"Discord webhook {resp.status_code}: {resp.text[:200]}")
            return False
        except (httpx.ConnectError, httpx.TimeoutException, OSError) as e:
            last_exc = e
            if delay is not None:
                await asyncio.sleep(delay)
        except Exception as e:
            logger.warning(f"Discord send failed: {e}")
            return False
    logger.warning(f"Discord send failed after {attempt} attempts: {last_exc}")
    return False


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%d %b %Y · %H:%M UTC")


# ── Stats fetcher ─────────────────────────────────────────────────────────────

async def _stats(channels: list[str]) -> list[dict]:
    """Return embed fields with live DB stats for the given stat categories."""
    try:
        from .database import async_session
        from .models import User, License, IssueReport, Review, SecurityAlert, Payment, Device

        async with async_session() as db:
            fields = []

            if "users" in channels:
                total = (await db.execute(select(func.count()).select_from(User))).scalar() or 0
                pro = (await db.execute(
                    select(func.count()).select_from(License).where(
                        License.tier == "premium", License.is_revoked == False
                    )
                )).scalar() or 0
                verified = (await db.execute(
                    select(func.count()).select_from(User).where(User.email_verified == True)
                )).scalar() or 0
                fields.append({
                    "name": "👥 Users",
                    "value": f"**{total}** total\n🟢 Pro: **{pro}** · Free: **{total - pro}**\n✅ Verified: **{verified}**",
                    "inline": True,
                })

            if "devices" in channels:
                total_dev = (await db.execute(select(func.count()).select_from(Device))).scalar() or 0
                blocked = (await db.execute(
                    select(func.count()).select_from(Device).where(Device.is_blocked == True)
                )).scalar() or 0
                fields.append({
                    "name": "💻 Devices",
                    "value": f"**{total_dev}** registered\n🔴 Blocked: **{blocked}**",
                    "inline": True,
                })

            if "revenue" in channels:
                rev = (await db.execute(
                    select(func.sum(Payment.amount)).where(Payment.status == "captured")
                )).scalar() or 0
                count = (await db.execute(
                    select(func.count()).select_from(Payment).where(Payment.status == "captured")
                )).scalar() or 0
                fields.append({
                    "name": "💵 Revenue",
                    "value": f"**₹{rev / 100:,.0f}** total\n📦 {count} payments",
                    "inline": True,
                })

            if "issues" in channels:
                open_i = (await db.execute(
                    select(func.count()).select_from(IssueReport).where(IssueReport.resolved == False)
                )).scalar() or 0
                total_i = (await db.execute(select(func.count()).select_from(IssueReport))).scalar() or 0
                fields.append({
                    "name": "🐛 Issues",
                    "value": f"**{total_i}** total\n🔴 Open: **{open_i}**",
                    "inline": True,
                })

            if "security" in channels:
                unres = (await db.execute(
                    select(func.count()).select_from(SecurityAlert).where(SecurityAlert.resolved == False)
                )).scalar() or 0
                total_s = (await db.execute(select(func.count()).select_from(SecurityAlert))).scalar() or 0
                fields.append({
                    "name": "🔒 Security Alerts",
                    "value": f"**{total_s}** total\n🔴 Unresolved: **{unres}**",
                    "inline": True,
                })

            if "reviews" in channels:
                avg = (await db.execute(select(func.avg(Review.rating)))).scalar()
                total_r = (await db.execute(select(func.count()).select_from(Review))).scalar() or 0
                avg_str = f"{avg:.1f} ⭐" if avg else "N/A"
                fields.append({
                    "name": "⭐ Reviews",
                    "value": f"**{total_r}** reviews\nAvg: **{avg_str}**",
                    "inline": True,
                })

            return fields
    except Exception as e:
        logger.warning(f"Stats fetch failed: {e}")
        return []


# ── Fire helpers ──────────────────────────────────────────────────────────────

async def _fire_async(webhook_url: str, payload: dict, stat_channels: list[str]):
    if not webhook_url:
        return
    embed = payload["embeds"][0]
    stat_fields = await _stats(stat_channels)
    if stat_fields:
        embed.setdefault("fields", [])
        embed["fields"].append({"name": "\u200b", "value": "**── Live Stats ─���**", "inline": False})
        embed["fields"].extend(stat_fields)
    embed.setdefault("footer", {"text": f"Orieon  ·  {_now()}", "icon_url": "https://orieon.in/favicon.ico"})
    await _send(webhook_url, payload)


def _fire(webhook_url: str, embed: dict, stat_channels: list[str] = []):
    if not webhook_url:
        return
    if not settings.ENABLE_DISCORD_ALERTS:
        return
    payload = {
        "username": "Orieon",
        "avatar_url": "https://orieon.in/favicon.ico",
        "embeds": [embed],
    }
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_fire_async(webhook_url, payload, stat_channels))
    except RuntimeError:
        pass


def _wh(channel: str) -> str:
    return {
        "signups":       settings.DISCORD_WH_SIGNUPS,
        "devices":       settings.DISCORD_WH_DEVICES,
        "subscriptions": settings.DISCORD_WH_SUBSCRIPTIONS,
        "alerts":        settings.DISCORD_WH_ALERTS,
        "reports":       settings.DISCORD_WH_REPORTS,
        "security":      settings.DISCORD_WH_SECURITY,
        "activity":      settings.DISCORD_WH_ACTIVITY,
    }.get(channel, "")


# ── Alert templates ───────────────────────────────────────────────────────────

def alert_new_signup(user_id: str, country: str = ""):
    flag = f" · 🌍 {country}" if country else ""
    _fire(_wh("signups"), {
        "title": "🆕 New User Signed Up",
        "description": (
            f"> A new account was just created on Orieon.\n\n"
            f"**User ID:** `{user_id[:8]}…`{flag}\n"
            f"**Time:** {_now()}"
        ),
        "color": _GREEN,
    }, stat_channels=["users", "revenue"])


def alert_new_device(user_id: str, device_name: str = "", ip: str = "", country: str = ""):
    flag = f" · 🌍 {country}" if country else ""
    desc = (
        f"> An existing user just logged in from a **new device**.\n\n"
        f"**User ID:** `{user_id[:8]}…`{flag}\n"
    )
    if device_name:
        desc += f"**Device:** {device_name}\n"
    desc += f"**IP:** `{ip or 'unknown'}`\n**Time:** {_now()}"
    _fire(_wh("devices"), {
        "title": "💻 New Device Login",
        "description": desc,
        "color": _BLUE,
    }, stat_channels=["users", "devices"])


def alert_new_payment(user_id: str, plan: str, amount: str):
    _fire(_wh("subscriptions"), {
        "title": "💰 Payment Received",
        "description": (
            f"> A user just completed a payment and upgraded to Pro.\n\n"
            f"**User ID:** `{user_id[:8]}…`\n"
            f"**Plan:** {plan}\n"
            f"**Amount:** {amount}\n"
            f"**Time:** {_now()}"
        ),
        "color": _GREEN,
    }, stat_channels=["users", "revenue"])


def alert_license_activated(user_id: str, tier: str):
    _fire(_wh("subscriptions"), {
        "title": "✅ License Activated",
        "description": (
            f"> A license was activated via activation code.\n\n"
            f"**User ID:** `{user_id[:8]}…`\n"
            f"**Tier:** {tier}\n"
            f"**Time:** {_now()}"
        ),
        "color": _TEAL,
    }, stat_channels=["users", "revenue"])


def alert_error(endpoint: str, error: str, ip: str = ""):
    _fire(_wh("alerts"), {
        "title": "🚨 Server Error",
        "description": (
            f"> An unhandled exception occurred in the backend.\n\n"
            f"**Endpoint:** `{endpoint}`\n"
            f"**IP:** `{ip or 'unknown'}`\n"
            f"**Time:** {_now()}\n\n"
            f"**Error:**\n```\n{error[:600]}\n```"
        ),
        "color": _RED,
    }, stat_channels=["issues"])


def alert_issue_report(category: str, device_id: str, description: str = "", user_email: str = ""):
    lines = [
        f"> A user submitted a bug/issue report from the app.\n",
        f"**Category:** {category}",
        f"**Device ID:** `{device_id[:32]}`",
    ]
    if user_email:
        lines.append(f"**User:** {user_email}")
    if description:
        lines.append(f"**Description:**\n> {description[:400]}")
    lines.append(f"**Time:** {_now()}")
    _fire(_wh("reports"), {
        "title": "🐛 Bug Report Submitted",
        "description": "\n".join(lines),
        "color": _YELLOW,
    }, stat_channels=["issues"])


def alert_support_ticket(
    ticket_id: str,
    category: str,
    description: str,
    user_id: str = "",
    user_email: str = "",
    device_id: str = "",
    ip: str = "",
    priority: str = "normal",
):
    priority_map = {
        "urgent": ("🔴 Urgent", _RED),
        "high":   ("🟠 High",   _ORANGE),
        "normal": ("🟡 Normal", _YELLOW),
        "low":    ("🟢 Low",    _GREEN),
    }
    priority_label, color = priority_map.get(priority.lower(), ("🟡 Normal", _YELLOW))
    uid_line   = f"**User ID:** `{user_id[:8]}…`" if user_id else ""
    email_line = f"**Email:** {user_email}" if user_email else ""
    dev_line   = f"**Device ID:** `{device_id[:32]}`" if device_id else ""
    ip_line    = f"**IP:** `{ip}`" if ip else ""

    detail_lines = [l for l in [uid_line, email_line, dev_line, ip_line] if l]
    desc_block = f"\n**Description:**\n>>> {description[:600]}" if description else ""

    _fire(_wh("reports"), {
        "title": f"🎫 Support Ticket  ·  `{ticket_id}`",
        "description": (
            f"> A user opened a support ticket.\n\n"
            f"**Category:** {category}\n"
            f"**Priority:** {priority_label}\n"
            + ("\n".join(detail_lines) + "\n" if detail_lines else "")
            + desc_block + f"\n\n**Time:** {_now()}"
        ),
        "color": color,
    }, stat_channels=["issues"])


def alert_review(rating: int, review: str):
    stars = "⭐" * rating + "☆" * (5 - rating)
    sentiment = "😍 Excellent" if rating >= 5 else "😊 Good" if rating >= 4 else "😐 Mixed" if rating >= 3 else "😞 Poor"
    _fire(_wh("alerts"), {
        "title": f"📝 New Review  {stars}",
        "description": (
            f"> A user left a review.\n\n"
            f"**Rating:** {rating}/5  ·  {sentiment}\n"
            f"**Review:**\n> {review[:400]}\n\n"
            f"**Time:** {_now()}"
        ),
        "color": _ORANGE,
    }, stat_channels=["reviews"])


def alert_security(alert_type: str, details: str, ip: str = ""):
    severity_map = {
        "brute_force": ("🔴 High", _RED),
        "tamper":      ("🔴 Critical", _RED),
        "user_mismatch": ("🟠 Medium", _ORANGE),
        "replay_attack": ("🔴 High", _RED),
    }
    severity_label, color = severity_map.get(alert_type, ("🟡 Unknown", _YELLOW))
    _fire(_wh("security"), {
        "title": "🔒 Security Alert Triggered",
        "description": (
            f"> A security event was detected by the backend.\n\n"
            f"**Type:** `{alert_type}`\n"
            f"**Severity:** {severity_label}\n"
            f"**IP:** `{ip or 'unknown'}`\n"
            f"**Details:** {details[:400]}\n"
            f"**Time:** {_now()}"
        ),
        "color": color,
    }, stat_channels=["security", "users"])


def alert_admin_login(ip: str = "", user_agent: str = ""):
    _fire(_wh("activity"), {
        "title": "🛡️ Admin Panel Login",
        "description": (
            f"> The admin panel was accessed.\n\n"
            f"**IP:** `{ip or 'unknown'}`\n"
            f"**Browser:** {user_agent[:100] or 'unknown'}\n"
            f"**Time:** {_now()}\n\n"
            f"*If this wasn't you, change your admin password immediately.*"
        ),
        "color": _PURPLE,
    }, stat_channels=[])


def alert_admin_action(action: str, details: str = "", ip: str = ""):
    _fire(_wh("activity"), {
        "title": f"⚙️ Admin Action: {action}",
        "description": (
            f"> An action was performed in the admin panel.\n\n"
            + (f"**Details:** {details[:300]}\n" if details else "")
            + f"**IP:** `{ip or 'unknown'}`\n"
            f"**Time:** {_now()}"
        ),
        "color": _PURPLE,
    }, stat_channels=[])


def alert_custom(message: str):
    _fire(_wh("alerts"), {
        "title": "📢 Orieon Alert",
        "description": message[:2000],
        "color": _GREY,
    }, stat_channels=[])


def alert_device_removal_request(
    request_id: str,
    user_email: str,
    user_name: str,
    device_name: str,
    hardware_id: str,
    reason: str,
):
    _fire(_wh("devices"), {
        "title": "🖥️ Device Removal Request",
        "description": (
            f"**{user_name}** (`{user_email}`) wants to remove a device.\n"
            f"Review and approve/reject in the admin panel → Devices → Requests."
        ),
        "color": _YELLOW,
        "fields": [
            {"name": "Device", "value": device_name or "Unknown", "inline": True},
            {"name": "Hardware ID", "value": f"`{hardware_id[:16]}...`" if len(hardware_id) > 16 else f"`{hardware_id}`", "inline": True},
            {"name": "Reason", "value": reason[:500], "inline": False},
            {"name": "Request ID", "value": f"`{request_id}`", "inline": False},
        ],
        "footer": {"text": _now()},
    }, stat_channels=[])
