"""Password reset flow: forgot-password, reset-password, and the standalone HTML pages."""

import re
import secrets
import string
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...auth_utils import hash_password
from ...config import settings as app_settings
from ...database import get_db
from ...geo import get_client_ip
from ...security import log_security_alert
from ...email_service import send_password_reset_email
from ...models import User
from ...rate_limit_helper import require_rate_limit
from .schemas import ForgotPasswordRequest, ResetPasswordRequest

router = APIRouter()


@router.post("/forgot-password")
async def forgot_password(
    body: ForgotPasswordRequest, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    # Always return success (don't leak whether email exists)
    if user:
        # Clean up any other users' expired reset tokens while we're here (free housekeeping)
        await db.execute(
            select(User).where(
                User.reset_token != None,
                User.reset_token_expires_at < datetime.now(timezone.utc),
            )
        )
        from sqlalchemy import update as _upd
        await db.execute(
            _upd(User)
            .where(User.reset_token != None, User.reset_token_expires_at < datetime.now(timezone.utc))
            .values(reset_token=None, reset_token_expires_at=None)
        )

        # Generate a secure 64-char token (not brute-forceable) for final reset step
        token = secrets.token_urlsafe(48)
        user.reset_token = token
        user.reset_token_expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
        # Generate 6-digit OTP stored in verification_code for the account page flow
        otp = "".join(secrets.choice(string.digits) for _ in range(6))
        user.verification_code = otp
        user.verification_code_sent_at = datetime.now(timezone.utc)
        await db.commit()
        import asyncio

        # Send OTP email (account page flow) — also keep link for direct reset-page flow
        asyncio.create_task(send_password_reset_email(user.email, otp))
    return {"message": "If the email exists, a reset code has been sent"}


@router.post("/reset-password")
async def reset_password(
    body: ResetPasswordRequest, request: Request, db: AsyncSession = Depends(get_db)
):
    ip = get_client_ip(request)

    # Per-token rate limit
    reset_key = f"reset:{body.token[:16]}"
    try:
        require_rate_limit(reset_key, app_settings.RL_RESET_PASSWORD_PER_EMAIL_MAX, app_settings.RL_RESET_PASSWORD_PER_EMAIL_WINDOW, "Too many attempts. Try again in {retry_after} seconds.")
    except HTTPException:
        import asyncio
        asyncio.create_task(log_security_alert(
            alert_type="brute_force",
            severity="high",
            source_ip=ip,
            endpoint="/api/auth/reset-password",
            details=f"Reset token abuse — {app_settings.RL_RESET_PASSWORD_PER_EMAIL_MAX}+ attempts",
        ))
        raise

    # Find user by reset token
    result = await db.execute(select(User).where(User.reset_token == body.token))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(400, "Invalid or expired reset link")

    # Check 10-minute expiry
    if user.reset_token_expires_at and datetime.now(timezone.utc) > user.reset_token_expires_at:
        user.reset_token = None
        user.reset_token_expires_at = None
        await db.commit()
        raise HTTPException(400, "Reset link expired. Please request a new one.")

    # Validate password strength
    if len(body.new_password) < app_settings.MIN_PASSWORD_LENGTH:
        raise HTTPException(422, f"Password must be at least {app_settings.MIN_PASSWORD_LENGTH} characters")
    if app_settings.REQUIRE_PASSWORD_UPPERCASE and not re.search(r'[A-Z]', body.new_password):
        raise HTTPException(422, "Password must contain at least one uppercase letter")
    if app_settings.REQUIRE_PASSWORD_LOWERCASE and not re.search(r'[a-z]', body.new_password):
        raise HTTPException(422, "Password must contain at least one lowercase letter")
    if app_settings.REQUIRE_PASSWORD_DIGIT and not re.search(r'[0-9]', body.new_password):
        raise HTTPException(422, "Password must contain at least one digit")
    if app_settings.REQUIRE_PASSWORD_SYMBOL and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:\'",.<>?/\\`~]', body.new_password):
        raise HTTPException(422, "Password must contain at least one symbol (!@#$%^&*...)")

    user.password_hash = hash_password(body.new_password)
    user.reset_token = None
    user.reset_token_expires_at = None
    await db.commit()
    return {"message": "Password reset successfully"}


@router.get("/reset-page")
async def reset_page(token: str, db: AsyncSession = Depends(get_db)):
    """Serve the password reset HTML page. Opened from the email link."""
    from fastapi.responses import HTMLResponse

    # Shared styles
    BASE_STYLE = """
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { background: #0D1117; color: #F0F6FC; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; }
    .bg-glow { position: fixed; top: -200px; right: -200px; width: 600px; height: 600px; border-radius: 50%; background: radial-gradient(circle, rgba(255,77,0,0.06) 0%, transparent 60%); filter: blur(80px); pointer-events: none; }
    .card { position: relative; max-width: 440px; width: 100%; margin: 20px; padding: 44px 36px; background: #161B22; border: 1px solid rgba(255,255,255,0.06); border-radius: 20px; box-shadow: 0 24px 80px rgba(0,0,0,0.5); }
    .logo { text-align: center; margin-bottom: 6px; }
    .logo span { font-size: 26px; font-weight: 800; background: linear-gradient(135deg, #FF4D00, #FF8C00); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
    .subtitle { text-align: center; color: rgba(240,246,252,0.4); font-size: 13px; margin-bottom: 32px; }
    .footer { text-align: center; color: rgba(240,246,252,0.15); font-size: 11px; margin-top: 24px; }
    """

    # Sanitize token to prevent XSS injection in HTML template
    if not re.match(r'^[A-Za-z0-9_\-\.]+$', token):
        return HTMLResponse("<h1>Invalid token</h1>", status_code=400)

    # Validate token
    result = await db.execute(select(User).where(User.reset_token == token))
    user = result.scalar_one_or_none()

    if not user or not user.reset_token_expires_at or datetime.now(timezone.utc) > user.reset_token_expires_at:
        return HTMLResponse(content=f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon - Link Expired</title>
  <style>
    {BASE_STYLE}
    .icon {{ width: 56px; height: 56px; margin: 0 auto 20px; border-radius: 50%; background: rgba(255,77,0,0.08); border: 1px solid rgba(255,77,0,0.15); display: flex; align-items: center; justify-content: center; }}
    .icon svg {{ width: 24px; height: 24px; color: #FF4D00; }}
    .msg {{ color: rgba(240,246,252,0.5); font-size: 14px; line-height: 1.7; text-align: center; }}
    .msg strong {{ color: rgba(240,246,252,0.7); }}
  </style>
</head>
<body>
  <div class="bg-glow"></div>
  <div class="card">
    <div class="logo"><span>Orieon</span></div>
    <p class="subtitle">Password Reset</p>
    <div class="icon">
      <svg fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
    </div>
    <p class="msg">This reset link has <strong>expired</strong> or is invalid.<br>Please open Orieon and request a new one.</p>
    <p class="footer">Links are valid for 10 minutes after being sent.</p>
  </div>
</body>
</html>""", status_code=200)

    min_len = app_settings.MIN_PASSWORD_LENGTH
    return HTMLResponse(content=f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon - Reset Password</title>
  <style>
    {BASE_STYLE}
    label {{ display: block; font-size: 12px; color: rgba(240,246,252,0.45); margin-bottom: 6px; font-weight: 600; letter-spacing: 0.03em; }}
    .input-wrap {{ position: relative; margin-bottom: 18px; }}
    input {{ width: 100%; padding: 13px 44px 13px 14px; background: #0D1117; border: 1px solid rgba(255,255,255,0.06); border-radius: 12px; color: #F0F6FC; font-size: 14px; outline: none; transition: border 0.2s; }}
    input:focus {{ border-color: rgba(255,77,0,0.35); }}
    input::placeholder {{ color: rgba(240,246,252,0.2); }}
    .toggle-pw {{ position: absolute; right: 12px; top: 50%; transform: translateY(-50%); background: none; border: none; color: rgba(240,246,252,0.2); cursor: pointer; padding: 4px; }}
    .toggle-pw:hover {{ color: rgba(240,246,252,0.5); }}
    .strength {{ display: flex; gap: 4px; margin: -10px 0 18px 0; }}
    .strength-bar {{ flex: 1; height: 3px; border-radius: 2px; background: rgba(255,255,255,0.06); transition: background 0.3s; }}
    .strength-bar.s1 {{ background: #ff4444; }}
    .strength-bar.s2 {{ background: #ff8800; }}
    .strength-bar.s3 {{ background: #ffbb00; }}
    .strength-bar.s4 {{ background: #88cc00; }}
    .strength-bar.s5 {{ background: #00cc66; }}
    .strength-label {{ font-size: 11px; color: rgba(240,246,252,0.3); margin: -14px 0 18px 2px; transition: color 0.3s; }}
    .requirements {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 20px; }}
    .req {{ font-size: 11px; padding: 4px 10px; border-radius: 6px; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.04); color: rgba(240,246,252,0.25); transition: all 0.2s; }}
    .req.met {{ background: rgba(255,77,0,0.06); border-color: rgba(255,77,0,0.15); color: #FF8C00; }}
    .btn {{ width: 100%; padding: 14px; background: linear-gradient(135deg, #FF4D00, #FF7700, #FF8C00); color: #fff; border: none; border-radius: 12px; font-size: 14px; font-weight: 700; cursor: pointer; transition: all 0.2s; box-shadow: 0 4px 20px rgba(255,77,0,0.25); }}
    .btn:hover {{ box-shadow: 0 6px 28px rgba(255,77,0,0.35); transform: translateY(-1px); }}
    .btn:disabled {{ opacity: 0.35; cursor: not-allowed; transform: none; box-shadow: none; }}
    .error {{ background: rgba(255,60,60,0.08); border: 1px solid rgba(255,60,60,0.15); color: #ff6b6b; padding: 11px 14px; border-radius: 10px; font-size: 12px; margin-bottom: 18px; display: none; }}
    .timer {{ text-align: center; color: rgba(240,246,252,0.2); font-size: 11px; margin-top: 18px; }}
    .timer strong {{ color: rgba(255,140,0,0.5); }}

    /* Success state */
    .success-view {{ display: none; text-align: center; }}
    .check-circle {{ width: 72px; height: 72px; margin: 0 auto 20px; border-radius: 50%; background: rgba(255,77,0,0.08); border: 2px solid rgba(255,77,0,0.2); display: flex; align-items: center; justify-content: center; animation: pulse-in 0.5s ease-out; }}
    .check-circle svg {{ width: 32px; height: 32px; color: #FF4D00; animation: check-draw 0.4s ease-out 0.2s both; }}
    @keyframes pulse-in {{ 0% {{ transform: scale(0.5); opacity: 0; }} 100% {{ transform: scale(1); opacity: 1; }} }}
    @keyframes check-draw {{ 0% {{ opacity: 0; transform: scale(0.5); }} 100% {{ opacity: 1; transform: scale(1); }} }}
    .success-title {{ font-size: 20px; font-weight: 700; color: #F0F6FC; margin-bottom: 8px; }}
    .success-msg {{ font-size: 13px; color: rgba(240,246,252,0.45); line-height: 1.6; margin-bottom: 28px; }}
    .success-msg strong {{ color: rgba(255,140,0,0.8); }}
    .divider {{ width: 60px; height: 2px; background: linear-gradient(90deg, #FF4D00, #FF8C00); border-radius: 1px; margin: 0 auto 20px; }}
    .close-hint {{ font-size: 12px; color: rgba(240,246,252,0.2); }}
  </style>
</head>
<body>
  <div class="bg-glow"></div>
  <div class="card">
    <div class="logo"><span>Orieon</span></div>
    <p class="subtitle">Create a new password for your account</p>

    <!-- Form -->
    <div id="form-view">
      <div id="error" class="error"></div>

      <label>New Password</label>
      <div class="input-wrap">
        <input type="password" id="pw1" placeholder="Enter new password" autocomplete="new-password" oninput="checkStrength()" />
        <button type="button" class="toggle-pw" onclick="toggleVis('pw1', this)">
          <svg width="16" height="16" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
        </button>
      </div>
      <div class="strength"><div class="strength-bar" id="sb1"></div><div class="strength-bar" id="sb2"></div><div class="strength-bar" id="sb3"></div><div class="strength-bar" id="sb4"></div><div class="strength-bar" id="sb5"></div></div>
      <div class="strength-label" id="strength-label"></div>

      <div class="requirements">
        <span class="req" id="req-len">{min_len}+ chars</span>
        <span class="req" id="req-upper">A-Z</span>
        <span class="req" id="req-lower">a-z</span>
        <span class="req" id="req-digit">0-9</span>
        <span class="req" id="req-symbol">!@#$</span>
      </div>

      <label>Confirm Password</label>
      <div class="input-wrap">
        <input type="password" id="pw2" placeholder="Re-enter password" autocomplete="new-password" />
        <button type="button" class="toggle-pw" onclick="toggleVis('pw2', this)">
          <svg width="16" height="16" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
        </button>
      </div>

      <button class="btn" id="submit-btn" onclick="handleSubmit()">Reset Password</button>
      <div class="timer">This link expires in <strong>10 minutes</strong></div>
    </div>

    <!-- Success -->
    <div class="success-view" id="success-view">
      <div class="check-circle">
        <svg fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
      </div>
      <div class="success-title">Password Updated</div>
      <div class="divider"></div>
      <p class="success-msg">
        Your password has been reset successfully.<br>
        Head back to <strong>Orieon</strong> and login with your new password.
      </p>
      <p class="close-hint">You can close this tab now.</p>
    </div>
  </div>
  <p class="footer" style="margin-top: 20px;">Orieon &middot; On-device subtitles & translation</p>

  <script>
    const TOKEN = "{token}";
    const MIN_LEN = {min_len};
    const API = window.location.origin + "/api/auth/reset-password";

    function toggleVis(id, btn) {{
      const inp = document.getElementById(id);
      const isPassword = inp.type === "password";
      inp.type = isPassword ? "text" : "password";
      btn.style.color = isPassword ? "rgba(255,140,0,0.6)" : "rgba(240,246,252,0.2)";
    }}

    function checkStrength() {{
      const pw = document.getElementById("pw1").value;
      let score = 0;
      const hasLen = pw.length >= MIN_LEN;
      const hasUpper = /[A-Z]/.test(pw);
      const hasLower = /[a-z]/.test(pw);
      const hasDigit = /[0-9]/.test(pw);
      const hasSymbol = /[!@#$%^&*()_+\\-=\\[\\]{{}};:'",.<>?/\\\\`~]/.test(pw);

      if (hasLen) score++;
      if (hasUpper) score++;
      if (hasLower) score++;
      if (hasDigit) score++;
      if (hasSymbol) score++;

      document.getElementById("req-len").className = "req" + (hasLen ? " met" : "");
      document.getElementById("req-upper").className = "req" + (hasUpper ? " met" : "");
      document.getElementById("req-lower").className = "req" + (hasLower ? " met" : "");
      document.getElementById("req-digit").className = "req" + (hasDigit ? " met" : "");
      document.getElementById("req-symbol").className = "req" + (hasSymbol ? " met" : "");

      for (let i = 1; i <= 5; i++) {{
        document.getElementById("sb" + i).className = "strength-bar" + (i <= score ? " s" + score : "");
      }}

      const labels = ["", "Very weak", "Weak", "Fair", "Good", "Strong"];
      const colors = ["", "#ff4444", "#ff8800", "#ffbb00", "#88cc00", "#00cc66"];
      const el = document.getElementById("strength-label");
      el.textContent = pw.length > 0 ? labels[score] : "";
      el.style.color = colors[score] || "rgba(240,246,252,0.3)";
    }}

    async function handleSubmit() {{
      const pw1 = document.getElementById("pw1").value;
      const pw2 = document.getElementById("pw2").value;
      const btn = document.getElementById("submit-btn");
      hide("error");

      if (pw1.length < MIN_LEN) return showErr("Password must be at least " + MIN_LEN + " characters");
      if (!/[A-Z]/.test(pw1)) return showErr("Must contain an uppercase letter");
      if (!/[a-z]/.test(pw1)) return showErr("Must contain a lowercase letter");
      if (!/[0-9]/.test(pw1)) return showErr("Must contain a digit");
      if (!/[!@#$%^&*()_+\\-=\\[\\]{{}};:'",.<>?/\\\\`~]/.test(pw1)) return showErr("Must contain a symbol");
      if (pw1 !== pw2) return showErr("Passwords don't match");

      btn.disabled = true;
      btn.textContent = "Resetting...";

      try {{
        const res = await fetch(API, {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ token: TOKEN, new_password: pw1 }}),
        }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Reset failed");
        window.location.href = "/api/auth/reset-done";
      }} catch (e) {{
        showErr(e.message);
        btn.disabled = false;
        btn.textContent = "Reset Password";
      }}
    }}

    function showErr(msg) {{
      const el = document.getElementById("error");
      el.textContent = msg;
      el.style.display = "block";
    }}
    function hide(id) {{ document.getElementById(id).style.display = "none"; }}

    document.getElementById("pw2").addEventListener("keydown", e => {{ if (e.key === "Enter") handleSubmit(); }});
  </script>
</body>
</html>""", status_code=200)


@router.get("/reset-done")
async def reset_done():
    """Post-reset humor page with redirect back to the app."""
    from fastapi.responses import HTMLResponse

    return HTMLResponse(content="""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon - Password Reset Done</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { background: #0D1117; color: #F0F6FC; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; overflow: hidden; }
    .bg-glow { position: fixed; top: -200px; right: -200px; width: 600px; height: 600px; border-radius: 50%; background: radial-gradient(circle, rgba(255,77,0,0.06) 0%, transparent 60%); filter: blur(80px); pointer-events: none; }
    .bg-glow-2 { position: fixed; bottom: -300px; left: -200px; width: 500px; height: 500px; border-radius: 50%; background: radial-gradient(circle, rgba(255,140,0,0.04) 0%, transparent 60%); filter: blur(80px); pointer-events: none; }
    .card { position: relative; max-width: 460px; width: 100%; margin: 20px; padding: 48px 40px; background: #161B22; border: 1px solid rgba(255,255,255,0.06); border-radius: 20px; box-shadow: 0 24px 80px rgba(0,0,0,0.5); text-align: center; }
    .logo span { font-size: 26px; font-weight: 800; background: linear-gradient(135deg, #FF4D00, #FF8C00); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
    .check-wrap { margin: 24px auto; width: 80px; height: 80px; position: relative; }
    .check-circle { width: 80px; height: 80px; border-radius: 50%; background: rgba(255,77,0,0.06); border: 2px solid rgba(255,77,0,0.2); display: flex; align-items: center; justify-content: center; animation: pop-in 0.5s cubic-bezier(0.175, 0.885, 0.32, 1.275); }
    .check-circle svg { width: 36px; height: 36px; color: #FF4D00; }
    @keyframes pop-in { 0% { transform: scale(0); opacity: 0; } 100% { transform: scale(1); opacity: 1; } }
    .confetti { position: absolute; width: 6px; height: 6px; border-radius: 1px; animation: confetti-fall 1.5s ease-out forwards; opacity: 0; }
    @keyframes confetti-fall { 0% { transform: translateY(0) rotate(0deg); opacity: 1; } 100% { transform: translateY(120px) rotate(720deg); opacity: 0; } }
    .title { font-size: 22px; font-weight: 700; margin-bottom: 12px; animation: fade-up 0.5s 0.3s both; }
    .divider { width: 60px; height: 2px; background: linear-gradient(90deg, #FF4D00, #FF8C00); border-radius: 1px; margin: 0 auto 20px; animation: fade-up 0.5s 0.4s both; }
    @keyframes fade-up { 0% { opacity: 0; transform: translateY(10px); } 100% { opacity: 1; transform: translateY(0); } }
    .humor { animation: fade-up 0.6s 0.5s both; margin-bottom: 28px; }
    .humor .q { font-size: 14px; color: rgba(240,246,252,0.5); margin-bottom: 16px; line-height: 1.6; }
    .humor .q strong { color: rgba(240,246,252,0.75); }
    .yes-btn { display: inline-block; padding: 10px 28px; background: rgba(255,77,0,0.08); border: 1px solid rgba(255,77,0,0.2); border-radius: 10px; color: #FF8C00; font-size: 13px; font-weight: 600; cursor: pointer; transition: all 0.2s; }
    .yes-btn:hover { background: rgba(255,77,0,0.12); border-color: rgba(255,77,0,0.3); }
    .reveal { display: none; animation: fade-up 0.4s both; margin-bottom: 28px; }
    .reveal .nope { font-size: 28px; margin-bottom: 14px; letter-spacing: 1px; color: rgba(240,246,252,0.7); }
    .reveal .msg { font-size: 13px; color: rgba(240,246,252,0.4); line-height: 1.7; }
    .reveal .msg strong { color: rgba(255,140,0,0.7); }
    .back-btn { display: none; width: 100%; padding: 14px; background: linear-gradient(135deg, #FF4D00, #FF7700, #FF8C00); color: #fff; border: none; border-radius: 12px; font-size: 14px; font-weight: 700; cursor: pointer; transition: all 0.2s; box-shadow: 0 4px 20px rgba(255,77,0,0.25); animation: fade-up 0.4s 0.2s both; }
    .back-btn:hover { box-shadow: 0 6px 28px rgba(255,77,0,0.35); transform: translateY(-1px); }
    .footer { color: rgba(240,246,252,0.12); font-size: 11px; margin-top: 24px; animation: fade-up 0.5s 0.8s both; }
  </style>
</head>
<body>
  <div class="bg-glow"></div>
  <div class="bg-glow-2"></div>

  <div class="card">
    <div class="logo"><span>Orieon</span></div>

    <div class="check-wrap" id="check-wrap">
      <div class="check-circle">
        <svg fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
      </div>
    </div>

    <div class="title">Password Updated</div>
    <div class="divider"></div>

    <div class="humor" id="humor">
      <p class="q">Your password has been changed successfully.<br><strong>Wanna see it?</strong></p>
      <button class="yes-btn" onclick="showReveal()">Yeah, show me!</button>
    </div>

    <div class="reveal" id="reveal">
      <div class="nope">nice try though</div>
      <p class="msg">
        We don't store your password. Not even we can see it.<br>
        That's the whole point.<br><br>
        Now head back to <strong>Orieon</strong> and login<br>with your shiny new password.
      </p>
    </div>

    <button class="back-btn" id="back-btn" onclick="goBack()">Back to Orieon</button>
  </div>

  <p class="footer">Orieon &middot; Your password is safe with us. Actually, it's safe FROM us.</p>

  <script>
    setTimeout(() => {
      const wrap = document.getElementById("check-wrap");
      const colors = ["#FF4D00", "#FF8C00", "#FFB347", "#FF6B35", "#FFA500"];
      for (let i = 0; i < 20; i++) {
        const c = document.createElement("div");
        c.className = "confetti";
        c.style.background = colors[Math.floor(Math.random() * colors.length)];
        c.style.left = (30 + Math.random() * 20) + "px";
        c.style.top = (30 + Math.random() * 20) + "px";
        c.style.animationDelay = (Math.random() * 0.5) + "s";
        c.style.transform = "rotate(" + (Math.random() * 360) + "deg)";
        wrap.appendChild(c);
      }
    }, 400);

    function showReveal() {
      document.getElementById("humor").style.display = "none";
      document.getElementById("reveal").style.display = "block";
      document.getElementById("back-btn").style.display = "block";
    }

    function goBack() {
      // Try custom protocol to open Orieon app directly
      window.location.href = "orieon://login";
      // If no handler registered, fallback after 2s
      setTimeout(() => {
        document.getElementById("back-btn").textContent = "Close this tab and open Orieon";
        document.getElementById("back-btn").style.background = "rgba(255,255,255,0.04)";
        document.getElementById("back-btn").style.boxShadow = "none";
        document.getElementById("back-btn").style.cursor = "default";
        document.getElementById("back-btn").onclick = null;
      }, 2000);
    }
  </script>
</body>
</html>""", status_code=200)
