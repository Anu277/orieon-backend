# Orieon Backend

FastAPI backend for [Orieon](https://orieon.in) — an offline AI-powered video player with real-time transcription and translation.

## Stack

- **Python 3.12** + **FastAPI** + **Uvicorn**
- **PostgreSQL** (Neon serverless) via **SQLAlchemy async** + **asyncpg**
- **Alembic** for database migrations
- **JWT RS256** for license signing and session tokens
- **Razorpay** (India payments) + **Paddle** (international payments)
- **Cloudflare R2** for file/image storage
- **Resend** + Gmail SMTP for transactional email
- Deployed on **Google Cloud Run**

## Project Structure

```
app/
├── main.py              # App entry point, middleware, lifespan
├── config.py            # All settings via pydantic-settings (.env)
├── models.py            # SQLAlchemy ORM models
├── database.py          # Async engine + session factory
├── deps.py              # FastAPI dependencies (auth, rate limiting)
├── security.py          # Rate limiter, security headers, admin audit middleware
├── license_utils.py     # JWT license signing/verification (RS256)
├── geo.py               # IP geolocation + geo-aware pricing
├── email_service.py     # Transactional email (Resend + Gmail fallback)
├── discord.py           # Discord webhook alerts
├── r2.py                # Cloudflare R2 upload helper
└── routes/
    ├── auth.py          # Register, login, verify email, password reset
    ├── payment.py       # Razorpay + Paddle checkout, webhooks, license activation
    ├── license.py       # License validation, device management
    ├── admin.py         # Admin panel API
    ├── feedback.py      # User feedback
    ├── issues.py        # Bug reports
    ├── telemetry.py     # App telemetry + benchmark results
    └── updates.py       # App update checks
alembic/
└── versions/            # Migration history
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

## Security Notes

- OpenAPI/Swagger docs are fully disabled in all environments
- RSA keys must be set via environment variables — never committed to git
- `keys/` folder is excluded from both git and Docker
- All payment webhooks verify HMAC signatures before processing
- Rate limiting is applied on all sensitive endpoints
- `DEPLOYMENT_ENV=prod` enforces strict secret validation on startup
