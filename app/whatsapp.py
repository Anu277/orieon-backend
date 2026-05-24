"""WhatsApp alerts via CallMeBot (free API for personal use)."""

import asyncio
import logging
from urllib.parse import quote

import httpx
from sqlalchemy import select, func

from .config import settings

logger = logging.getLogger("orieon.whatsapp")


async def _send(message: str) -> bool:
    """Send a WhatsApp message via CallMeBot. Returns True on success."""
    if not settings.WHATSAPP_PHONE or not settings.WHATSAPP_APIKEY:
        return False

    url = (
        f"https://api.callmebot.com/whatsapp.php"
        f"?phone={quote(settings.WHATSAPP_PHONE)}"
        f"&text={quote(message)}"
        f"&apikey={quote(settings.WHATSAPP_APIKEY)}"
    )

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                return True
            logger.warning(f"CallMeBot returned {resp.status_code}: {resp.text[:200]}")
            return False
    except Exception as e:
        logger.warning(f"WhatsApp alert failed: {e}")
        return False


async def _get_stats(stat_type: str = "general") -> str:
    """Fetch live stats from DB based on alert type."""
    try:
        from .database import async_session
        from .models import User, License, IssueReport, Review, SecurityAlert, Payment

        async with async_session() as db:
            lines = []

            if stat_type in ("signup", "general"):
                total_users = (await db.execute(select(func.count()).select_from(User))).scalar() or 0
                pro_users = (await db.execute(
                    select(func.count()).select_from(License).where(License.tier == "premium", License.is_revoked == False)
                )).scalar() or 0
                free_users = total_users - pro_users
                lines.append(f"👥 Users: *{total_users}* (Pro: {pro_users} | Free: {free_users})")

            if stat_type in ("payment", "general"):
                total_revenue = (await db.execute(
                    select(func.sum(Payment.amount)).where(Payment.status == "captured")
                )).scalar() or 0
                total_payments = (await db.execute(
                    select(func.count()).select_from(Payment).where(Payment.status == "captured")
                )).scalar() or 0
                lines.append(f"💵 Revenue: *₹{total_revenue / 100:,.0f}* ({total_payments} payments)")

            if stat_type == "review":
                total_reviews = (await db.execute(select(func.count()).select_from(Review))).scalar() or 0
                avg_rating = (await db.execute(select(func.avg(Review.rating)))).scalar()
                avg_str = f"{avg_rating:.1f}" if avg_rating else "N/A"
                lines.append(f"⭐ Reviews: *{total_reviews}* (Avg: {avg_str}/5)")

            if stat_type == "issue":
                total_issues = (await db.execute(select(func.count()).select_from(IssueReport))).scalar() or 0
                open_issues = (await db.execute(
                    select(func.count()).select_from(IssueReport).where(IssueReport.resolved == False)
                )).scalar() or 0
                lines.append(f"🐛 Issues: *{total_issues}* (Open: {open_issues})")

            if stat_type == "security":
                total_alerts = (await db.execute(select(func.count()).select_from(SecurityAlert))).scalar() or 0
                unresolved = (await db.execute(
                    select(func.count()).select_from(SecurityAlert).where(SecurityAlert.resolved == False)
                )).scalar() or 0
                lines.append(f"🔒 Alerts: *{total_alerts}* (Unresolved: {unresolved})")

            if stat_type == "error":
                total_users = (await db.execute(select(func.count()).select_from(User))).scalar() or 0
                open_issues = (await db.execute(
                    select(func.count()).select_from(IssueReport).where(IssueReport.resolved == False)
                )).scalar() or 0
                lines.append(f"👥 Users: *{total_users}* | 🐛 Open issues: *{open_issues}*")

            return "\n".join(lines) if lines else ""
    except Exception as e:
        logger.warning(f"Failed to fetch stats: {e}")
        return ""


async def _send_with_stats(message: str, stat_type: str = "general"):
    """Send message with live stats appended at the bottom."""
    stats = await _get_stats(stat_type)
    if stats:
        message += f"\n\n─────────────\n{stats}"
    await _send(message)


def send_whatsapp(message: str, stat_type: str = "general"):
    """Fire-and-forget WhatsApp alert with stats. Safe to call from anywhere."""
    if not settings.WHATSAPP_PHONE or not settings.WHATSAPP_APIKEY:
        return
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_send_with_stats(message, stat_type))
    except RuntimeError:
        pass


# ── Pre-built alert templates ───────────────────────────────────────────────

def alert_new_signup(email: str, country: str = ""):
    """New user signed up."""
    loc = f" from {country}" if country else ""
    send_whatsapp(f"🆕 *New Signup*\n{email}{loc}", stat_type="signup")


def alert_new_payment(email: str, plan: str, amount: str):
    """Payment received."""
    send_whatsapp(f"💰 *Payment Received*\n{email}\nPlan: {plan}\nAmount: {amount}", stat_type="payment")


def alert_error(endpoint: str, error: str, ip: str = ""):
    """Server error occurred."""
    msg = f"🚨 *Server Error*\nEndpoint: {endpoint}\nError: {error[:300]}"
    if ip:
        msg += f"\nIP: {ip}"
    send_whatsapp(msg, stat_type="error")


def alert_security(alert_type: str, details: str, ip: str = ""):
    """Security alert triggered."""
    msg = f"🔒 *Security Alert*\nType: {alert_type}\n{details[:300]}"
    if ip:
        msg += f"\nIP: {ip}"
    send_whatsapp(msg, stat_type="security")


def alert_license_activated(email: str, tier: str):
    """License activated."""
    send_whatsapp(f"✅ *License Activated*\n{email}\nTier: {tier}", stat_type="payment")


def alert_issue_report(category: str, device_id: str):
    """User reported a bug."""
    send_whatsapp(f"🐛 *Bug Report*\nCategory: {category}\nDevice: {device_id[:12]}...", stat_type="issue")


def alert_review(rating: int, review: str):
    """User left a review."""
    stars = "⭐" * rating
    send_whatsapp(f"📝 *New Review* {stars}\n{review[:200]}", stat_type="review")


def alert_custom(message: str):
    """Send any custom message."""
    send_whatsapp(message, stat_type="general")
