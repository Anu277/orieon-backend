# Orieon Backend

FastAPI backend for [Orieon](https://orieon.in) — an offline AI-powered video player with real-time transcription and translation.

## Stack

- **Python 3.12** + **FastAPI** + **Uvicorn**
- **PostgreSQL** (Neon serverless) via **SQLAlchemy async** + **asyncpg**
- **Alembic** for database migrations
- **JWT RS256** for license signing and session tokens
- **Razorpay** (India payments) + **Paddle** (international payments)
- **Redis** (Upstash) for rate limiting, caches, and the payment SSE queue — shared across instances
- **Cloudflare R2** for file/image storage
- **Resend** + Gmail SMTP for transactional email
- Deployed on **Google Cloud Run**

## Project Structure

```
app/
├── main.py              # App entry point, middleware, lifespan
├── config.py            # All settings via pydantic-settings (.env)
├── database.py          # Async engine + session factory
├── lifespan.py          # Startup: RSA key check, DB connect/retry, idempotent schema patches, seeding
├── deps.py              # FastAPI dependencies (auth, rate limiting, admin audit)
├── security.py          # Rate limiter, security headers middleware, admin audit middleware
├── db_concurrency.py    # Global semaphore capping concurrent DB-writing requests
├── auth_utils.py        # bcrypt hashing + password policy
├── license_utils.py     # JWT license signing/verification (RS256) + session tokens (HS256)
├── device_fingerprint.py# HMAC device fingerprinting (signup/login hardware verification)
├── geo.py               # IP geolocation + geo-aware pricing
├── redis_client.py      # Shared async Redis client (get_redis() — returns None if REDIS_URL unset)
├── r2.py                # Cloudflare R2 upload (image/log validation before storage) + presigned URLs
├── discord.py           # Discord webhook alerts
├── personality.py       # Notification copy templates per user "personality"
├── moderation.py        # Disposable-email + profanity checks
├── avatars.py           # Curated avatar URL catalog + validator
├── logging_setup.py     # Logging config
├── email_service/       # Gmail SMTP primary, Resend HTTP API fallback, HTML templates
├── models/
│   ├── user.py          # User, Device, AdminUser, AdminSession, AdminAuditLog
│   ├── billing.py        # ActivationCode, License, Plan, Payment, CheckoutToken
│   ├── content.py         # Notification (+ read/dismissed tracking), Setting, SiteContent
│   └── ops.py              # Telemetry, BenchmarkResult, IssueReport, Review, SecurityAlert, SiteVisit, WaitlistEntry, DeviceRemovalRequest
├── routes/
│   ├── license.py        # License validation, activation
│   ├── telemetry.py      # Ping, benchmark, notification read-state, tamper alerts
│   ├── feedback.py       # Desktop app reviews (public listing)
│   ├── issues.py         # Bug reports (desktop/web/support ticket)
│   ├── updates.py        # App update checks
│   ├── web_dashboard.py  # Dashboard-originated reviews/issues
│   ├── internal_jobs.py  # Cron-secret-gated notification cleanup
│   ├── auth/             # signup/login, verification, password reset, devices, account
│   ├── payment/          # plans, checkout, Razorpay, Paddle, subscription status
│   └── admin/             # sessions, audit, metrics, security alerts, support, users/devices, licensing, settings/content
└── public_routes/         # site-content, stats, downloads, contact, plans, waitlist, avatars
alembic/
└── versions/            # Migration history (NOTE: some schema changes — e.g. BenchmarkResult's
                          # column-to-JSONB migration — live as idempotent SQL in lifespan.py
                          # instead of Alembic; check both when tracing schema history)
```

## Local Development

### 1. Clone and set up environment

```bash
git clone https://github.com/Anu277/orieon-backend.git
cd orieon-backend
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux
pip install -r requirements.txt
```

### 2. Configure environment variables

Create a `.env` file in the root (never commit this):

```env
DEPLOYMENT_ENV=test

DATABASE_URL_TEST=postgresql+asyncpg://user:pass@host/dbname
DATABASE_URL_PROD=postgresql+asyncpg://user:pass@host/dbname

RSA_PRIVATE_KEY=-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----
RSA_PUBLIC_KEY=-----BEGIN PUBLIC KEY-----\nMIIB...\n-----END PUBLIC KEY-----

SESSION_SECRET=your-random-secret-min-32-chars
ADMIN_API_KEY=your-admin-key
ADMIN_DEFAULT_PASSWORD=your-admin-password
REVIEW_HMAC_KEY=your-hmac-key

RAZORPAY_KEY_ID=rzp_live_...
RAZORPAY_KEY_SECRET=...
RAZORPAY_WEBHOOK_SECRET=...

PADDLE_API_KEY=...
PADDLE_SELLER_ID=...
PADDLE_WEBHOOK_SECRET=...
PADDLE_PRICE_ID_MONTHLY=pri_...
PADDLE_PRICE_ID_YEARLY=pri_...
PADDLE_SANDBOX=true

RESEND_API_KEY=re_...
GMAIL_USER=you@gmail.com
GMAIL_APP_PASSWORD=...

R2_ACCOUNT_ID=...
R2_ACCESS_KEY_ID=...
R2_SECRET_ACCESS_KEY=...
R2_PUBLIC_URL=https://cdn.orieon.in

REDIS_URL=rediss://default:<token>@<endpoint>.upstash.io:6379
```

### 3. Generate RSA keys (first time only)

```bash
python -c "
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
k = rsa.generate_private_key(65537, 2048)
print(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode())
print(k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())
"
```

Paste the output into `.env`, replacing newlines with `\n`.

### 4. Run database migrations

```bash
alembic upgrade head
```

### 5. Start the server

```bash
uvicorn app.main:app --reload --port 8027
```

API is available at `http://localhost:8027`.

## Database Migrations

```bash
# Apply all pending migrations
alembic upgrade head

# Check migration history
alembic history

# Create a new migration after model changes
alembic revision --autogenerate -m "describe your change"
```

Always run `alembic upgrade head` against the prod DB before deploying a new version.

## Deployment (Google Cloud Run)

### Build and push image

```bash
gcloud builds submit --tag asia-south1-docker.pkg.dev/PROJECT_ID/orieon-backend/api:latest
```

### Deploy

```bash
gcloud run deploy orieon-backend \
  --image asia-south1-docker.pkg.dev/PROJECT_ID/orieon-backend/api:latest \
  --region asia-south1 \
  --platform managed \
  --allow-unauthenticated \
  --port 8080 \
  --memory 512Mi \
  --cpu 1 \
  --concurrency 30 \
  --min-instances 0 \
  --max-instances 10
```

Set all secrets as environment variables via `gcloud run services update --set-env-vars`.

## Redis (Upstash)

Rate limiting, five response caches (stats/plans/paddle-prices/site-content/reviews), a few dedup/cooldown throttles, and the payment-completion SSE stream are all backed by Redis via `app/redis_client.py`. This is what actually makes multi-instance Cloud Run scaling safe — before this, each of those lived as a plain Python dict, so a second instance got its own independent copy (rate limits silently multiplied by instance count, and a webhook landing on a different instance than the browser's open SSE connection would drop the payment notification entirely).

**Every call site falls back gracefully if `REDIS_URL` is empty** — rate limiting becomes allow-everything, caches fall back to a local in-process dict, and the payment stream falls back to a local `asyncio.Queue`. This keeps local dev working without a Redis instance, but that fallback is single-instance-only — never rely on it in production.

- Free-tier Upstash (256MB / 500K commands per month) comfortably covers current traffic; the rate limiter is the store to watch if traffic grows significantly, since it's hit on every rate-limited request rather than cached.
- The payment SSE queue (`routes/payment/checkout.py`) uses `RPUSH`/`BLPOP` (not a plain cache) — the webhook pushes an activation payload onto a per-user Redis list, and the SSE handler blocks on that list with a 25s timeout (matching the old `asyncio.Queue` + `wait_for(timeout=25)` shape). The key self-expires after 60s so an abandoned checkout tab doesn't leak state.
- The Paddle-price and public-reviews caches each use two keys (a short-TTL "fresh" key plus a no-TTL "stale" key) so a Paddle API outage or DB hiccup can still serve the last known-good response instead of an empty result — same stale-serve-on-failure behavior the original in-memory versions had.

## Known Issues / Tech Debt

- **Admin audit-log gap**: `routes/admin/users_devices.py` calls `log_admin_action()` with a mismatched signature (passes `ip=`, which doesn't exist; never passes `request`). Because the function swallows exceptions silently, device-removal approve/reject actions currently produce **no audit log entry**. Needs a signature fix at that call site.
- `routes/auth/signup_login.py` and `routes/admin/settings_content.py` are the two largest/most multi-purpose files (signup+login+trial; settings+notifications+free-plan+site-content+plans CRUD) — candidates for splitting if touched again.
- `routes/payment/razorpay.py` and `routes/payment/paddle.py` are near-parallel provider-specific implementations; a shared abstraction could cut the duplication.
- `db_write_slot()` concurrency guard is applied to some mutating routes but not all.
- Device-removal-and-cooldown logic is duplicated across `admin/users_devices.py` (x2) and `admin/support.py`.
- `misc/dead/auth_schemas.py` is explicitly quarantined dead code, safe to delete.

## Security Notes

- OpenAPI/Swagger docs are fully disabled in all environments
- RSA keys must be set via environment variables — never committed to git
- `keys/` folder is excluded from both git and Docker
- All payment webhooks verify HMAC signatures before processing
- Rate limiting is applied on all sensitive endpoints
- `DEPLOYMENT_ENV=prod` enforces strict secret validation on startup
