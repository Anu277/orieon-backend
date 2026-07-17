"""Account profile: name/personality updates, license status, model key, web notifications, account page."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import settings as app_settings
from ...database import get_db
from ...deps import get_current_user, get_max_devices
from ...license_utils import sign_license
from ...models import Device, License, Notification, User
from .schemas import (
    LicenseStatusRequest,
    MarkWebNotifRequest,
    UpdateAvatarRequest,
    UpdateNameRequest,
    UpdatePersonalityRequest,
)

router = APIRouter()


@router.get("/me")
async def get_me(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return current user profile info."""
    from sqlalchemy import func
    count_result = await db.execute(
        select(func.count()).select_from(Device).where(Device.user_id == current_user.id)
    )
    devices_used = count_result.scalar()
    max_devices = await get_max_devices(db)
    return {
        "name": current_user.name or "",
        "email": current_user.email,
        "avatar_url": current_user.avatar_url,
        "member_since": current_user.created_at.isoformat() if current_user.created_at else "",
        "devices_used": devices_used,
        "devices_limit": max_devices,
    }


@router.post("/update-name")
async def update_name(
    body: UpdateNameRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update the authenticated user's display name."""
    name = body.name.strip()
    if not name or len(name) > 100:
        raise HTTPException(422, "Name must be 1-100 characters")
    current_user.name = name
    await db.commit()
    return {"ok": True, "name": current_user.name}


@router.post("/update-avatar")
async def update_avatar(
    body: UpdateAvatarRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update the authenticated user's avatar. Must be one of the curated catalog URLs."""
    from ...avatars import is_valid_avatar_url
    if not is_valid_avatar_url(body.avatar_url):
        raise HTTPException(422, "Invalid avatar selection.")
    current_user.avatar_url = body.avatar_url
    await db.commit()
    return {"ok": True, "avatar_url": current_user.avatar_url}


@router.post("/update-personality")
async def update_personality(
    body: UpdatePersonalityRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update the authenticated user's personality preference."""
    from ...personality import VALID_PERSONALITIES
    if body.personality not in VALID_PERSONALITIES:
        raise HTTPException(422, f"Invalid personality. Choose from: {', '.join(VALID_PERSONALITIES)}")
    current_user.personality = body.personality
    await db.commit()
    return {"ok": True, "personality": current_user.personality}


@router.post("/license-status")
async def get_license_status(
    body: LicenseStatusRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Returns the current user's active license tier and expiry. Used by plan step to skip plan selection."""
    from sqlalchemy import case as sa_case

    lic_result = await db.execute(
        select(License)
        .where(
            License.user_id == current_user.id,
            License.is_revoked == False,
        )
        .order_by(
            sa_case((License.tier != "free_trial", 0), else_=1),
            License.expires_at.desc(),
        )
        .limit(1)
    )
    lic = lic_result.scalar_one_or_none()

    if not lic:
        return {"tier": "free", "license_key": None, "expires_at": None, "days_left": None}

    now = datetime.now(timezone.utc)
    exp = lic.expires_at.replace(tzinfo=timezone.utc) if lic.expires_at and lic.expires_at.tzinfo is None else lic.expires_at
    if exp and exp < now:
        return {"tier": "free", "license_key": None, "expires_at": None, "days_left": None}

    days_left = (exp - now).days if exp else None

    # Re-sign license key with correct hardware_id if provided
    hw = body.hardware_id or lic.hardware_id or ""
    license_key = sign_license(str(current_user.id), hw, lic.tier, exp) if hw else lic.license_key

    return {
        "tier": lic.tier,
        "license_key": license_key,
        "expires_at": exp.isoformat() if exp else None,
        "days_left": max(0, days_left) if days_left is not None else None,
    }


@router.post("/models/key")
async def get_model_decryption_key(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the AES key for decrypting whisper model files (.enc).

    Released ONLY to users with a valid, non-free, non-revoked, unexpired license
    (premium / enterprise / free_trial — the trial is full-Pro). Free tier → 403.
    The key lives in MODEL_AES_KEY (backend env); it is never embedded in the
    client binary. Clients cache it encrypted-at-rest for offline reuse.
    """
    from sqlalchemy import case as sa_case

    now = datetime.now(timezone.utc)
    lic = (await db.execute(
        select(License)
        .where(
            License.user_id == current_user.id,
            License.is_revoked == False,
            License.tier != "free",
            License.expires_at > now,
        )
        .order_by(
            sa_case((License.tier != "free_trial", 0), else_=1),
            License.expires_at.desc(),
        )
        .limit(1)
    )).scalar_one_or_none()

    if lic is None:
        raise HTTPException(403, "no_active_license")

    key = app_settings.MODEL_AES_KEY
    if not key:
        # Misconfiguration — fail closed, don't leak that the gate passed.
        raise HTTPException(503, "model_key_unavailable")

    return {"key": key, "tier": lic.tier}


@router.get("/notifications")
async def get_web_notifications(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return notifications for the web dashboard (auth token based, no hardware ID needed)."""
    from ...models import NotificationWebDismissed, NotificationWebRead
    now = datetime.now(timezone.utc)

    dismissed_result = await db.execute(
        select(NotificationWebDismissed.notification_id).where(
            NotificationWebDismissed.user_id == current_user.id,
        )
    )
    dismissed_ids = set(dismissed_result.scalars().all())

    q = select(Notification).where(
        (Notification.target == "all")
        | ((Notification.target == "specific_user") & (Notification.target_user_id == current_user.id))
    ).where(
        (Notification.expires_at == None) | (Notification.expires_at > now)
    ).where(
        (Notification.send_after == None) | (Notification.send_after <= now)
    )
    if dismissed_ids:
        q = q.where(Notification.id.notin_(dismissed_ids))
    q = q.order_by(Notification.created_at.desc()).limit(30)

    result = await db.execute(q)
    notifs = result.scalars().all()

    read_result = await db.execute(
        select(NotificationWebRead.notification_id).where(
            NotificationWebRead.user_id == current_user.id,
            NotificationWebRead.notification_id.in_([n.id for n in notifs]),
        )
    )
    read_ids = {str(r) for r in read_result.scalars().all()}

    return {"notifications": [
        {
            "id": str(n.id),
            "title": n.title,
            "message": n.message,
            "type": n.type,
            "created_at": n.created_at.isoformat() if n.created_at else None,
            "read": str(n.id) in read_ids,
        }
        for n in notifs
    ]}


@router.post("/notifications/mark-read")
async def mark_web_notifications_read(
    body: MarkWebNotifRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from ...models import NotificationWebRead
    import uuid as _uuid
    for nid in body.notification_ids:
        try:
            uid = _uuid.UUID(nid)
        except ValueError:
            continue
        existing = await db.execute(
            select(NotificationWebRead).where(
                NotificationWebRead.user_id == current_user.id,
                NotificationWebRead.notification_id == uid,
            )
        )
        if not existing.scalar_one_or_none():
            db.add(NotificationWebRead(user_id=current_user.id, notification_id=uid))
    await db.commit()
    return {"ok": True}


@router.post("/notifications/delete")
async def delete_web_notifications(
    body: MarkWebNotifRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Hide the given notifications from this user's feed. Does not affect
    other recipients of a broadcast notification — see NotificationWebDismissed."""
    from ...models import NotificationWebDismissed
    import uuid as _uuid
    for nid in body.notification_ids:
        try:
            uid = _uuid.UUID(nid)
        except ValueError:
            continue
        existing = await db.execute(
            select(NotificationWebDismissed).where(
                NotificationWebDismissed.user_id == current_user.id,
                NotificationWebDismissed.notification_id == uid,
            )
        )
        if not existing.scalar_one_or_none():
            db.add(NotificationWebDismissed(user_id=current_user.id, notification_id=uid))
    await db.commit()
    return {"ok": True}


@router.post("/notifications/delete-all")
async def delete_all_web_notifications(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Hide every notification currently visible to this user."""
    from ...models import NotificationWebDismissed
    now = datetime.now(timezone.utc)

    visible = await db.execute(
        select(Notification.id).where(
            (Notification.target == "all")
            | ((Notification.target == "specific_user") & (Notification.target_user_id == current_user.id))
        ).where(
            (Notification.expires_at == None) | (Notification.expires_at > now)
        ).where(
            (Notification.send_after == None) | (Notification.send_after <= now)
        )
    )
    ids = visible.scalars().all()

    already_dismissed = await db.execute(
        select(NotificationWebDismissed.notification_id).where(
            NotificationWebDismissed.user_id == current_user.id,
            NotificationWebDismissed.notification_id.in_(ids),
        )
    )
    already_ids = set(already_dismissed.scalars().all())

    for nid in ids:
        if nid not in already_ids:
            db.add(NotificationWebDismissed(user_id=current_user.id, notification_id=nid))
    await db.commit()
    return {"ok": True, "deleted": len(ids)}


@router.get("/account")
async def account_page():
    """Secure account page — 3 steps: send code → verify → new password."""
    from fastapi.responses import HTMLResponse
    return HTMLResponse(content=r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon — Secure Account</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #0D1117; color: #F0F6FC;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      min-height: 100vh; display: flex; flex-direction: column;
      align-items: center; justify-content: center; padding: 24px 16px;
    }
    .glow {
      position: fixed; top: -200px; left: 50%; transform: translateX(-50%);
      width: 700px; height: 500px; border-radius: 50%;
      background: radial-gradient(circle, rgba(255,77,0,0.07) 0%, transparent 65%);
      filter: blur(80px); pointer-events: none;
    }
    .card {
      width: 100%; max-width: 420px;
      background: #0F1419; border: 1px solid rgba(255,255,255,0.06);
      border-radius: 20px; overflow: hidden;
      box-shadow: 0 24px 80px rgba(0,0,0,0.5); position: relative; z-index: 1;
    }
    .card-top { height: 3px; background: linear-gradient(90deg, #FF4D00, #FF8C00); }
    .card-body { padding: 32px 28px; }
    .logo { display: flex; align-items: center; gap: 10px; margin-bottom: 24px; }
    .logo-icon {
      width: 30px; height: 30px; border-radius: 8px;
      background: rgba(255,77,0,0.12); border: 1px solid rgba(255,77,0,0.2);
      display: flex; align-items: center; justify-content: center; font-size: 14px;
    }
    .logo-name { font-size: 17px; font-weight: 700; }

    /* Steps indicator */
    .steps { display: flex; align-items: center; gap: 0; margin-bottom: 28px; }
    .step-dot {
      width: 28px; height: 28px; border-radius: 50%; display: flex; align-items: center;
      justify-content: center; font-size: 11px; font-weight: 700; flex-shrink: 0;
      border: 2px solid rgba(255,255,255,0.08); color: rgba(255,255,255,0.2);
      background: transparent; transition: all .3s;
    }
    .step-dot.active { border-color: #FF4D00; color: #FF4D00; background: rgba(255,77,0,0.08); }
    .step-dot.done { border-color: #FF4D00; background: #FF4D00; color: #fff; }
    .step-line { flex: 1; height: 2px; background: rgba(255,255,255,0.06); margin: 0 6px; transition: background .3s; }
    .step-line.done { background: rgba(255,77,0,0.4); }
    .step-label { font-size: 10px; color: rgba(255,255,255,0.2); text-align: center; margin-top: 4px; white-space: nowrap; }

    h2 { font-size: 19px; font-weight: 700; margin-bottom: 6px; }
    .sub { font-size: 13px; color: rgba(240,246,252,0.35); margin-bottom: 22px; line-height: 1.5; }
    .label { font-size: 11px; font-weight: 600; color: rgba(240,246,252,0.3); text-transform: uppercase; letter-spacing: .06em; margin-bottom: 6px; display: block; }
    input {
      width: 100%; padding: 12px 14px;
      background: #0D1117; border: 1px solid rgba(255,255,255,0.07);
      border-radius: 10px; color: #F0F6FC; font-size: 14px; outline: none;
      transition: border-color .2s; margin-bottom: 16px;
    }
    input:focus { border-color: rgba(255,77,0,0.4); }
    input::placeholder { color: rgba(240,246,252,0.15); }
    .input-row { position: relative; }
    .eye-btn {
      position: absolute; right: 12px; top: 12px;
      background: none; border: none; cursor: pointer;
      color: rgba(240,246,252,0.2); padding: 2px; font-size: 16px; line-height: 1;
    }
    .eye-btn:hover { color: rgba(240,246,252,0.5); }
    .btn {
      width: 100%; padding: 13px;
      background: linear-gradient(135deg, #FF4D00, #FF7700);
      color: #fff; border: none; border-radius: 10px;
      font-size: 14px; font-weight: 700; cursor: pointer;
      transition: all .2s; box-shadow: 0 4px 20px rgba(255,77,0,0.25); margin-top: 4px;
    }
    .btn:hover:not(:disabled) { transform: translateY(-1px); box-shadow: 0 6px 28px rgba(255,77,0,0.35); }
    .btn:disabled { opacity: .4; cursor: not-allowed; transform: none; box-shadow: none; }
    .err {
      background: rgba(255,60,60,0.08); border: 1px solid rgba(255,60,60,0.15);
      color: #ff7070; padding: 10px 13px; border-radius: 8px;
      font-size: 12px; margin-bottom: 14px; display: none;
    }
    .otp-wrap { display: flex; gap: 8px; margin-bottom: 16px; }
    .otp-wrap input {
      flex: 1; text-align: center; font-size: 20px; font-weight: 700;
      letter-spacing: .05em; padding: 12px 4px; margin-bottom: 0;
    }
    .resend { font-size: 12px; color: rgba(240,246,252,0.25); text-align: center; margin-top: 12px; }
    .resend a { color: #FF4D00; cursor: pointer; text-decoration: none; }
    .strength { height: 3px; border-radius: 2px; background: rgba(255,255,255,0.06); margin: -12px 0 16px; overflow: hidden; }
    .strength-bar { height: 100%; width: 0; border-radius: 2px; transition: all .3s; }
    .req-list { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 16px; }
    .req { font-size: 10px; padding: 3px 8px; border-radius: 5px; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.05); color: rgba(240,246,252,0.2); transition: all .2s; }
    .req.met { background: rgba(255,77,0,0.07); border-color: rgba(255,77,0,0.2); color: rgba(255,140,0,0.8); }

    /* Success */
    .success-view { display: none; text-align: center; }
    .check-ring {
      width: 64px; height: 64px; border-radius: 50%; margin: 0 auto 16px;
      background: rgba(255,77,0,0.08); border: 2px solid rgba(255,77,0,0.25);
      display: flex; align-items: center; justify-content: center;
    }
    .check-ring svg { width: 28px; height: 28px; stroke: #FF4D00; }
    footer { margin-top: 20px; font-size: 11px; color: rgba(240,246,252,0.12); text-align: center; }
    footer a { color: rgba(255,140,0,0.35); text-decoration: none; }
    .view { display: none; }
    .view.active { display: block; }
  </style>
</head>
<body>
  <div class="glow"></div>
  <div class="card">
    <div class="card-top"></div>
    <div class="card-body">

      <div class="logo">
        <div class="logo-icon">&#128274;</div>
        <span class="logo-name">Orieon</span>
      </div>

      <!-- Step indicator -->
      <div>
        <div class="steps">
          <div class="step-dot active" id="dot1">1</div>
          <div class="step-line" id="line1"></div>
          <div class="step-dot" id="dot2">2</div>
          <div class="step-line" id="line2"></div>
          <div class="step-dot" id="dot3">3</div>
        </div>
        <div style="display:flex;justify-content:space-between;margin-bottom:24px;">
          <span class="step-label" style="color:rgba(240,246,252,0.4);">Email</span>
          <span class="step-label">Verify code</span>
          <span class="step-label">New password</span>
        </div>
      </div>

      <!-- Step 1: Email -->
      <div class="view active" id="step1">
        <h2>Secure your account</h2>
        <p class="sub">Enter your email. We'll send a 6-digit verification code — only the account owner can proceed.</p>
        <label class="label">Email address</label>
        <input type="email" id="email-input" placeholder="you@example.com" autocomplete="email" />
        <div class="err" id="err1"></div>
        <button class="btn" id="btn1" onclick="sendCode()">Send Verification Code</button>
      </div>

      <!-- Step 2: OTP -->
      <div class="view" id="step2">
        <h2>Check your email</h2>
        <p class="sub" id="otp-sub">Enter the 6-digit code sent to your email. Expires in 10 minutes.</p>
        <label class="label">Verification code</label>
        <div class="otp-wrap">
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o0" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o1" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o2" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o3" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o4" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o5" />
        </div>
        <div class="err" id="err2"></div>
        <button class="btn" id="btn2" onclick="verifyCode()">Verify Code</button>
        <p class="resend">Didn't receive it? <a onclick="resendCode()">Resend code</a></p>
      </div>

      <!-- Step 3: New password -->
      <div class="view" id="step3">
        <h2>Set new password</h2>
        <p class="sub">Choose a strong password. You'll use this to sign into Orieon.</p>
        <label class="label">New password</label>
        <div class="input-row">
          <input type="password" id="pw1" placeholder="New password" oninput="checkStrength()" />
          <button class="eye-btn" onclick="toggleVis('pw1',this)" type="button">&#128065;</button>
        </div>
        <div class="strength"><div class="strength-bar" id="sbar"></div></div>
        <div class="req-list">
          <span class="req" id="r-len">8+ chars</span>
          <span class="req" id="r-up">Uppercase</span>
          <span class="req" id="r-low">Lowercase</span>
          <span class="req" id="r-num">Number</span>
          <span class="req" id="r-sym">Symbol</span>
        </div>
        <label class="label">Confirm password</label>
        <div class="input-row">
          <input type="password" id="pw2" placeholder="Confirm password" />
          <button class="eye-btn" onclick="toggleVis('pw2',this)" type="button">&#128065;</button>
        </div>
        <div class="err" id="err3"></div>
        <button class="btn" id="btn3" onclick="submitPassword()">Update Password</button>
      </div>

      <!-- Success -->
      <div class="success-view" id="success-view">
        <div class="check-ring">
          <svg fill="none" viewBox="0 0 24 24" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
        </div>
        <h2 style="margin-bottom:8px;">Password updated</h2>
        <p style="font-size:13px;color:rgba(240,246,252,0.35);line-height:1.6;">
          Your password has been changed successfully.<br>
          Open Orieon and sign in with your new password.
        </p>
      </div>

    </div>
  </div>
  <footer>Orieon &middot; Account Security &middot; <a href="mailto:support@orieon.in">support@orieon.in</a></footer>

  <script>
    const params = new URLSearchParams(location.search);
    if (params.get('email')) document.getElementById('email-input').value = decodeURIComponent(params.get('email'));

    let _email = '', _token = '';

    function goStep(n) {
      document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
      document.getElementById('step' + n)?.classList.add('active');
      // Update dots
      for (let i = 1; i <= 3; i++) {
        const dot = document.getElementById('dot' + i);
        dot.classList.remove('active','done');
        if (i < n) dot.classList.add('done'), dot.innerHTML = '&#10003;';
        else if (i === n) dot.classList.add('active'), dot.innerHTML = i;
        else dot.innerHTML = i;
      }
      for (let i = 1; i <= 2; i++) {
        const line = document.getElementById('line' + i);
        line.classList.toggle('done', i < n);
      }
    }

    function showErr(id, msg) {
      const el = document.getElementById(id);
      el.textContent = msg; el.style.display = 'block';
    }
    function clearErr(id) { document.getElementById(id).style.display = 'none'; }

    async function sendCode() {
      clearErr('err1');
      _email = document.getElementById('email-input').value.trim();
      if (!_email || !_email.includes('@')) return showErr('err1', 'Enter a valid email address.');
      const btn = document.getElementById('btn1');
      btn.disabled = true; btn.textContent = 'Sending…';
      try {
        const res = await fetch('/api/auth/forgot-password', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ email: _email }),
        });
        if (!res.ok) throw new Error();
        document.getElementById('otp-sub').textContent = `Code sent to ${_email}. Expires in 10 minutes.`;
        goStep(2);
        setTimeout(() => document.getElementById('o0')?.focus(), 100);
      } catch {
        showErr('err1', 'Something went wrong. Please try again.');
        btn.disabled = false; btn.textContent = 'Send Verification Code';
      }
    }

    // OTP box auto-advance
    document.querySelectorAll('.otp-box').forEach((box, i) => {
      box.addEventListener('input', () => {
        box.value = box.value.replace(/\D/g,'').slice(-1);
        if (box.value && i < 5) document.getElementById('o'+(i+1)).focus();
        if (getOTP().length === 6) verifyCode();
      });
      box.addEventListener('keydown', e => {
        if (e.key === 'Backspace' && !box.value && i > 0) document.getElementById('o'+(i-1)).focus();
      });
    });

    function getOTP() { return [0,1,2,3,4,5].map(i => document.getElementById('o'+i).value).join(''); }

    async function verifyCode() {
      clearErr('err2');
      const code = getOTP();
      if (code.length !== 6) return showErr('err2', 'Enter the 6-digit code from your email.');
      const btn = document.getElementById('btn2');
      btn.disabled = true; btn.textContent = 'Verifying…';
      try {
        const res = await fetch('/api/auth/verify-reset-code', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ email: _email, code }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Invalid code');
        _token = data.token;
        goStep(3);
      } catch(e) {
        showErr('err2', e.message || 'Invalid or expired code. Try again.');
        btn.disabled = false; btn.textContent = 'Verify Code';
      }
    }

    async function resendCode() {
      clearErr('err2');
      [0,1,2,3,4,5].forEach(i => document.getElementById('o'+i).value = '');
      await sendCode();
      goStep(2);
    }

    function toggleVis(id, btn) {
      const inp = document.getElementById(id);
      inp.type = inp.type === 'password' ? 'text' : 'password';
    }

    function checkStrength() {
      const pw = document.getElementById('pw1').value;
      const checks = {
        'r-len': pw.length >= 8,
        'r-up': /[A-Z]/.test(pw),
        'r-low': /[a-z]/.test(pw),
        'r-num': /[0-9]/.test(pw),
        'r-sym': /[!@#$%^&*()_+\-=\[\];:'",.<>?/\\`~]/.test(pw),
      };
      const score = Object.values(checks).filter(Boolean).length;
      Object.entries(checks).forEach(([id, met]) => document.getElementById(id).classList.toggle('met', met));
      const bar = document.getElementById('sbar');
      const colors = ['','#ff4444','#ff7700','#ffaa00','#88cc00','#44bb44'];
      bar.style.width = (score * 20) + '%';
      bar.style.background = colors[score] || '';
    }

    async function submitPassword() {
      clearErr('err3');
      const pw1 = document.getElementById('pw1').value;
      const pw2 = document.getElementById('pw2').value;
      if (pw1.length < 8) return showErr('err3', 'Password must be at least 8 characters.');
      if (pw1 !== pw2) return showErr('err3', 'Passwords do not match.');
      const btn = document.getElementById('btn3');
      btn.disabled = true; btn.textContent = 'Updating…';
      try {
        const res = await fetch('/api/auth/reset-password', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ token: _token, new_password: pw1 }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Failed');
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        document.getElementById('success-view').style.display = 'block';
        document.querySelectorAll('.steps,.step-label').forEach(e => e.style.display='none');
      } catch(e) {
        showErr('err3', e.message || 'Something went wrong. The link may have expired.');
        btn.disabled = false; btn.textContent = 'Update Password';
      }
    }
  </script>
</body>
</html>""", status_code=200)
