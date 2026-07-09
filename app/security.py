"""Security middleware: rate limiting (per-IP + per-device), security headers, tamper alert logging."""

import json
import time
from collections import defaultdict
from datetime import datetime, timezone

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from .config import settings as app_settings
from .database import async_session
from .models import SecurityAlert


# ── In-memory rate limiter ──────────────────────────────────────────────────
# In production, use Redis. This is sufficient for single-instance deployments.

class RateLimitStore:
    def __init__(self):
        self._hits: dict[str, list[float]] = defaultdict(list)
        # Largest window_seconds ever used for each key, so cleanup doesn't
        # purge a key before its own window has actually elapsed (previously
        # hardcoded to 1 hour, which silently broke every 24h+ limit —
        # e.g. start-trial/feedback/telemetry — by forgetting hits after 1h
        # of inactivity, letting the limit reset far earlier than intended).
        self._windows: dict[str, float] = {}
        self._last_cleanup: float = time.time()
        self._cleanup_interval: float = 300.0  # Purge stale keys every 5 minutes

    def _maybe_cleanup(self, now: float):
        """Periodically purge keys with no recent hits to prevent unbounded memory growth."""
        if now - self._last_cleanup < self._cleanup_interval:
            return
        self._last_cleanup = now
        # Remove keys whose most recent hit is older than that key's own window
        # (not a fixed 1 hour — a 24h-window key must survive a full 24h idle).
        stale_keys = [
            k for k, hits in self._hits.items()
            if not hits or hits[-1] < now - self._windows.get(k, 3600)
        ]
        for k in stale_keys:
            del self._hits[k]
            self._windows.pop(k, None)

    def check(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds). retry_after is 0 if allowed."""
        now = time.time()
        self._windows[key] = max(self._windows.get(key, 0), window_seconds)
        self._maybe_cleanup(now)
        cutoff = now - window_seconds
        hits = self._hits[key]
        self._hits[key] = [t for t in hits if t > cutoff]
        if len(self._hits[key]) >= max_requests:
            # Calculate how long until the oldest hit expires
            oldest = self._hits[key][0] if self._hits[key] else now
            retry_after = int(oldest + window_seconds - now) + 1
            return False, max(retry_after, 1)
        self._hits[key].append(now)
        return True, 0


rate_store = RateLimitStore()


# ── Runtime-editable rate limit cache ────────────────────────────────────────
# Starts with values from config/env. Admin panel can override via
# PUT /api/admin/settings with keys like "RL_SIGNUP_MAX".
# Call reload_rate_limits() after updating settings to apply immediately.

_rate_limit_cache: dict[str, tuple[int, int]] = {}
_device_rate_limit_cache: dict[str, tuple[int, int]] = {}


def _build_rate_limits() -> dict[str, tuple[int, int]]:
    s = app_settings
    return {
        "/api/auth/signup": (s.RL_SIGNUP_MAX, s.RL_SIGNUP_WINDOW),
        "/api/auth/login": (s.RL_LOGIN_MAX, s.RL_LOGIN_WINDOW),
        "/api/auth/verify-email": (s.RL_VERIFY_EMAIL_MAX, s.RL_VERIFY_EMAIL_WINDOW),
        "/api/auth/forgot-password": (s.RL_FORGOT_PASSWORD_MAX, s.RL_FORGOT_PASSWORD_WINDOW),
        "/api/auth/reset-password": (s.RL_RESET_PASSWORD_MAX, s.RL_RESET_PASSWORD_WINDOW),
        "/api/feedback": (s.RL_FEEDBACK_MAX, s.RL_FEEDBACK_WINDOW),
        "/api/issues": (s.RL_ISSUES_MAX, s.RL_ISSUES_WINDOW),
        "/api/payment/create-order": (s.RL_PAYMENT_CREATE_MAX, s.RL_PAYMENT_CREATE_WINDOW),
        "/api/payment/verify": (s.RL_PAYMENT_VERIFY_MAX, s.RL_PAYMENT_VERIFY_WINDOW),
        "/api/payment/checkout-order": (s.RL_PAYMENT_CREATE_MAX, s.RL_PAYMENT_CREATE_WINDOW),
        "/api/payment/checkout-token": (s.RL_PAYMENT_CREATE_MAX, s.RL_PAYMENT_CREATE_WINDOW),
        "/api/payment/paddle/create-checkout": (s.RL_PAYMENT_CREATE_MAX, s.RL_PAYMENT_CREATE_WINDOW),
        "/api/payment/plans": (30, 60),        # 30 per minute per IP
        "/api/payment/exchange-token": (10, 300),
        "/api/telemetry/ping": (10, 60),           # 10 per minute per IP
        "/api/telemetry/benchmark": (5, 3600),     # 5 per hour per IP
        "/api/telemetry/tamper-alert": (5, 3600),  # 5 per hour per IP — prevents DoS
        "/api/license/validate": (10, 60),  # 10 per minute per IP
        "/api/admin/login": (s.RL_ADMIN_LOGIN_MAX, s.RL_ADMIN_LOGIN_WINDOW),
    }


def _build_device_rate_limits() -> dict[str, tuple[int, int]]:
    s = app_settings
    return {
        "/api/feedback": (s.RL_FEEDBACK_PER_DEVICE_MAX, s.RL_FEEDBACK_PER_DEVICE_WINDOW),
        "/api/issues": (s.RL_ISSUES_PER_DEVICE_MAX, s.RL_ISSUES_PER_DEVICE_WINDOW),
        "/api/telemetry/ping": (20, 3600),         # 20 pings per device per hour max
        "/api/auth/signup": (s.RL_SIGNUP_PER_DEVICE_MAX, s.RL_SIGNUP_PER_DEVICE_WINDOW),
        "/api/auth/login": (s.RL_LOGIN_PER_DEVICE_MAX, s.RL_LOGIN_PER_DEVICE_WINDOW),
    }


def reload_rate_limits(overrides: dict[str, str] | None = None):
    """Rebuild rate limit caches. Called on startup and after admin settings update.
    overrides: dict of setting keys from the DB settings table (e.g. {"RL_SIGNUP_MAX": "15"})
    """
    global _rate_limit_cache, _device_rate_limit_cache
    if overrides:
        # Temporarily patch app_settings attributes from DB overrides
        for key, val in overrides.items():
            if key.startswith("RL_") and hasattr(app_settings, key):
                try:
                    parsed = int(val)
                    if parsed < 1:
                        continue  # Never allow 0 or negative — would lock everyone out
                    object.__setattr__(app_settings, key, parsed)
                except (ValueError, TypeError):
                    pass
    _rate_limit_cache = _build_rate_limits()
    _device_rate_limit_cache = _build_device_rate_limits()


# Initialize on import
reload_rate_limits()


def get_rate_limits() -> dict[str, tuple[int, int]]:
    return _rate_limit_cache


def get_device_rate_limits() -> dict[str, tuple[int, int]]:
    return _device_rate_limit_cache


async def log_security_alert(
    alert_type: str,
    severity: str,
    source_ip: str,
    endpoint: str,
    details: str = "",
    device_id: str = "",
    request_body: str = "",
):
    """Fire-and-forget security alert to the database + email admin on critical."""
    try:
        async with async_session() as db:
            truncated_body = request_body[:2000] if request_body else ""
            alert = SecurityAlert(
                alert_type=alert_type,
                severity=severity,
                source_ip=source_ip,
                device_id=device_id,
                endpoint=endpoint,
                details=details,
                request_body=truncated_body,
            )
            db.add(alert)
            await db.commit()

        # Discord alert for critical/high severity — enrich with user/device info
        if severity in ("critical", "high"):
            from .discord import _fire, _wh, _now, _RED, _ORANGE
            color = _RED if severity == "critical" else _ORANGE
            sev_emoji = "🔴" if severity == "critical" else "🟠"

            # Try to look up user/device info from hardware_id
            email_line = device_line = country_line = plan_line = ""
            if device_id:
                try:
                    from sqlalchemy import select as _select
                    from .models import Device as _Device, User as _User, License as _License
                    async with async_session() as _db:
                        dev_row = await _db.execute(
                            _select(_Device, _User)
                            .join(_User, _Device.user_id == _User.id)
                            .where(_Device.hardware_id == device_id)
                            .limit(1)
                        )
                        row = dev_row.first()
                        if row:
                            dev, usr = row
                            email_line = f"\n**Email:** `{usr.email}`"
                            device_line = f"\n**Device:** {dev.device_name or device_id[:16]}"
                            country_line = f"\n**Country:** {usr.geo_country or usr.country or '—'}"
                            # active plan
                            lic_row = await _db.execute(
                                _select(_License.tier, _License.expires_at)
                                .where(_License.hardware_id == device_id)
                                .where(_License.is_revoked == False)
                                .order_by(_License.expires_at.desc())
                                .limit(1)
                            )
                            lic = lic_row.first()
                            if lic:
                                plan_line = f"\n**Plan:** {lic.tier} (expires {lic.expires_at.strftime('%Y-%m-%d') if lic.expires_at else '?'})"
                except Exception:
                    pass

            desc = (
                f"> A **{severity}** security event was detected.\n\n"
                f"**Type:** `{alert_type}`\n"
                f"**Endpoint:** `{endpoint}`\n"
                f"**IP:** `{source_ip or 'unknown'}`"
                f"{email_line}{device_line}{country_line}{plan_line}\n"
                f"**Details:** {details[:300]}"
            )
            _fire(_wh("security"), {
                "title": f"{sev_emoji} Security Alert — {alert_type.replace('_', ' ').title()}",
                "description": desc,
                "color": color,
                "footer": {"text": f"Orieon Security · {_now()}"},
            })

        # Email admin on critical/high severity alerts
        if severity in ("critical", "high") and app_settings.ADMIN_ALERT_EMAIL:
            try:
                from .email_service import send_email
                await send_email(
                    to=app_settings.ADMIN_ALERT_EMAIL,
                    subject=f"[Orieon Alert] {severity.upper()}: {alert_type}",
                    html=f"""
                    <div style="font-family: monospace; max-width: 600px; padding: 24px; background: #0A0A0A; color: #ccc; border-radius: 12px; border-left: 4px solid {'#FF0000' if severity == 'critical' else '#FF8C00'};">
                      <h2 style="color: {'#FF0000' if severity == 'critical' else '#FF8C00'}; margin: 0 0 16px 0;">Security Alert: {alert_type}</h2>
                      <table style="font-size: 13px; color: #999; border-collapse: collapse;">
                        <tr><td style="padding: 4px 12px 4px 0; color: #666;">Severity</td><td style="color: {'#FF0000' if severity == 'critical' else '#FF8C00'}; font-weight: bold;">{severity}</td></tr>
                        <tr><td style="padding: 4px 12px 4px 0; color: #666;">Endpoint</td><td>{endpoint}</td></tr>
                        <tr><td style="padding: 4px 12px 4px 0; color: #666;">Source IP</td><td>{source_ip}</td></tr>
                        <tr><td style="padding: 4px 12px 4px 0; color: #666;">Device ID</td><td>{device_id or '—'}</td></tr>
                        <tr><td style="padding: 4px 12px 4px 0; color: #666;">Details</td><td>{details[:500]}</td></tr>
                      </table>
                    </div>
                    """,
                )
            except Exception:  # nosec B110
                pass  # Don't let email failure break anything
    except Exception:  # nosec B110
        pass  # Don't let alert logging break the request


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


class AdminAuditMiddleware(BaseHTTPMiddleware):
    """Automatically log all admin write operations (POST/PUT/DELETE) to audit trail."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        # Only log admin write operations
        path = request.url.path
        method = request.method
        if path.startswith("/api/admin/") and method in ("POST", "PUT", "DELETE"):
            # Skip read-only endpoints
            if path in ("/api/admin/metrics", "/api/admin/users", "/api/admin/devices",
                         "/api/admin/payments", "/api/admin/plans", "/api/admin/settings",
                         "/api/admin/security-alerts", "/api/admin/reviews", "/api/admin/issues",
                         "/api/admin/notifications", "/api/admin/free-plan", "/api/admin/audit-log"):
                if method == "GET":
                    return response

            ip = request.client.host if request.client else ""
            session_id = getattr(request.state, 'admin_session_id', None) if hasattr(request.state, 'admin_session_id') else None

            try:
                from .models import AdminAuditLog
                async with async_session() as db:
                    log = AdminAuditLog(
                        session_id=session_id,
                        action=f"{method} {path}",
                        endpoint=path,
                        details=f"status={response.status_code}",
                        ip_address=ip,
                    )
                    db.add(log)
                    await db.commit()
            except Exception:  # nosec B110
                pass  # Don't let audit logging break requests

        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-IP + per-device rate limiting on sensitive endpoints."""

    @staticmethod
    def _get_client_ip(request: Request) -> str:
        """Extract the real client IP, respecting X-Forwarded-For behind trusted proxies.
        Only the leftmost (first) IP in X-Forwarded-For is used to prevent spoofing.
        IPv6 addresses are normalized to their short form for consistent rate limiting."""
        ip = request.client.host if request.client else "unknown"
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # Take only the first IP (client IP), ignore proxy chain
            first_ip = forwarded.split(",")[0].strip()
            if first_ip:
                ip = first_ip
        # Normalize IPv6 (e.g. ::ffff:127.0.0.1 -> 127.0.0.1, compress long forms)
        try:
            import ipaddress
            addr = ipaddress.ip_address(ip)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                ip = str(addr.ipv4_mapped)
            else:
                ip = str(addr)  # Compressed/normalized form
        except (ValueError, AttributeError):
            pass  # Keep raw string if parsing fails
        return ip

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        ip = self._get_client_ip(request)

        if not app_settings.ENABLE_RATE_LIMITING:
            return await call_next(request)

        if request.method != "POST":
            return await call_next(request)

        # ── Per-IP rate limit ──
        ip_limit = get_rate_limits().get(path)
        if ip_limit:
            max_req, window = ip_limit
            ip_key = f"ip:{ip}:{path}"
            allowed, retry_after = rate_store.check(ip_key, max_req, window)
            if not allowed:
                import asyncio
                asyncio.create_task(log_security_alert(
                    alert_type="rate_limit",
                    severity="medium",
                    source_ip=ip,
                    endpoint=path,
                    details=f"IP rate limit: {max_req} requests in {window}s",
                ))
                from fastapi.responses import JSONResponse
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": f"Too many requests. Please wait {retry_after} seconds.",
                        "retry_after": retry_after,
                    },
                    headers={"Retry-After": str(retry_after)},
                )

        # ── Per-device rate limit (for endpoints that send device_id in body,
        # or a nested device_fingerprint.hardware_id like signup/login) ──
        device_limit = get_device_rate_limits().get(path)
        if device_limit:
            try:
                body_bytes = await request.body()
                body_json = json.loads(body_bytes)
                device_id = body_json.get("device_id", "") or (
                    body_json.get("device_fingerprint") or {}
                ).get("hardware_id", "")
                if device_id:
                    max_req, window = device_limit
                    dev_key = f"dev:{device_id}:{path}"
                    allowed, retry_after = rate_store.check(dev_key, max_req, window)
                    if not allowed:
                        import asyncio
                        asyncio.create_task(log_security_alert(
                            alert_type="rate_limit",
                            severity="medium",
                            source_ip=ip,
                            device_id=device_id,
                            endpoint=path,
                            details=f"Device rate limit: {max_req} requests in {window}s",
                        ))
                        from fastapi.responses import JSONResponse
                        return JSONResponse(
                            status_code=429,
                            content={
                                "detail": f"This device has reached its limit. Try again in {retry_after} seconds.",
                                "retry_after": retry_after,
                            },
                            headers={"Retry-After": str(retry_after)},
                        )
            except Exception:  # nosec B110
                pass  # Body parse failed, skip device check

        return await call_next(request)
