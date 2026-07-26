from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Environment: "prod" or "test"
    # WARNING: Only set to "test" during development/CI. Production MUST be "prod".
    # Setting to "test" disables admin auth on localhost (security risk if accidentally deployed)
    DEPLOYMENT_ENV: str = "prod"

    # Database -switched based on DEPLOYMENT_ENV
    DATABASE_URL_PROD: str = ""
    DATABASE_URL_TEST: str = ""

    @property
    def DATABASE_URL(self) -> str:
        if self.DEPLOYMENT_ENV == "prod":
            return self.DATABASE_URL_PROD
        return self.DATABASE_URL_TEST

    # Max concurrent DB-writing requests across this instance, kept comfortably
    # under Neon's connection ceiling so a traffic burst queues in-process
    # (db_concurrency.py) instead of every request opening a connection at once.
    DB_WRITE_CONCURRENCY_LIMIT: int = 40
    DB_WRITE_QUEUE_TIMEOUT_SECONDS: float = 8.0

    # JWT / License signing — required in all environments, same keys everywhere
    RSA_PRIVATE_KEY: str = ""
    RSA_PUBLIC_KEY: str = ""
    # AES-256 key (64 hex chars) for decrypting whisper model .enc files.
    # Released to licensed clients via POST /api/auth/models/key. Same key the
    # `orieon encrypt-model` tool used to encrypt the models hosted on R2.
    MODEL_AES_KEY: str = ""
    SESSION_SECRET: str = "change-me-in-production"
    SESSION_TOKEN_EXPIRE_HOURS: int = 24 * 30  # 30 days

    # Device fingerprinting HMAC key — used to sign hardware_id for device ownership verification
    # MUST be set in production .env, different from other keys
    HMAC_DEVICE_KEY: str = "change-me-device-hmac-key"

    # Client fingerprint verification key — same value is embedded (XOR-split) in the
    # Tauri Rust binary (src-tauri/src/device_fingerprint.rs). Rust signs the raw
    # hardware components with it; backend verifies to detect JS-layer tampering.
    # Empty = verification skipped (old clients don't send client_signature).
    CLIENT_FINGERPRINT_KEY: str = ""

    # Cloudflare cache purge credentials — for purging /api/plans cache when pricing changes
    # Zone ID = account's zone ID for api.orieon.in
    # Purge Token = API token with cache purge permission (create in Cloudflare dashboard)
    # MUST be kept secret in .env, never commit to git
    CLOUDFLARE_ZONE_ID: str = ""
    CLOUDFLARE_PURGE_TOKEN: str = ""

    # Backend public URL (used in email links + checkout redirect)
    BACKEND_URL: str = "https://api.orieon.in"

    @property
    def EFFECTIVE_BACKEND_URL(self) -> str:
        if self.DEPLOYMENT_ENV != "prod":
            return "http://localhost:8027"
        return self.BACKEND_URL

    # Admin
    ADMIN_API_KEY: str = "change-me-admin-key"  # Kept as fallback, but username/password is primary
    ADMIN_DEFAULT_USERNAME: str = "admin"
    ADMIN_DEFAULT_PASSWORD: str = "change-me-admin-password"
    ADMIN_SESSION_MINUTES: int = 30
    ADMIN_ALERT_EMAIL: str = ""  # Email to notify on critical security alerts (leave empty to disable)

    # Scheduled jobs (Cloud Scheduler → internal endpoints, no human session)
    CRON_SECRET: str = "change-me-cron-secret"

    # Discord Webhook Alerts — one webhook per channel
    # Setup per channel: Edit Channel → Integrations → Webhooks → New Webhook → Copy URL
    DISCORD_WH_SIGNUPS:       str = ""  # #signups       — new user registrations
    DISCORD_WH_DEVICES:       str = ""  # #new-devices   — new device logins on existing accounts
    DISCORD_WH_SUBSCRIPTIONS: str = ""  # #subscriptions — payments + license activations
    DISCORD_WH_ALERTS:        str = ""  # #alerts        — server errors, unhandled exceptions
    DISCORD_WH_REPORTS:       str = ""  # #reports       — user bug reports + support tickets
    DISCORD_WH_SECURITY:      str = ""  # #security      — brute force, tamper, blocked devices
    DISCORD_WH_ACTIVITY:      str = ""  # #activity      — admin logins + admin panel actions

    # Email — Gmail SMTP primary, Resend fallback
    RESEND_API_KEY: str = ""
    FROM_EMAIL: str = "Orieon <hello@orieon.in>"
    GMAIL_USER: str = ""
    GMAIL_APP_PASSWORD: str = ""

    # Razorpay (India)
    RAZORPAY_KEY_ID: str = ""
    RAZORPAY_KEY_SECRET: str = ""
    RAZORPAY_WEBHOOK_SECRET: str = ""

    # Paddle (international)
    PADDLE_API_KEY: str = ""
    PADDLE_SELLER_ID: str = ""
    PADDLE_WEBHOOK_SECRET: str = ""
    PADDLE_PRICE_ID_MONTHLY: str = ""
    PADDLE_PRICE_ID_YEARLY: str = ""
    PADDLE_SANDBOX: bool = True  # set False in prod

    # Dev only — force a specific country code for testing geo-based payment routing
    # e.g. DEV_FORCE_COUNTRY=US → always uses Paddle regardless of real IP
    # Leave empty (default) in production — has no effect when DEPLOYMENT_ENV=prod
    DEV_FORCE_COUNTRY: str = ""

    # ── CORS ─────────────────────────────────────────────────────────────
    # Comma-separated list of allowed origins
    CORS_ORIGINS: str = "tauri://localhost,https://tauri.localhost,http://localhost:1420,http://localhost:5173,http://localhost:4173,http://localhost:3000,http://localhost:8100,https://orieon.in,https://www.orieon.in,https://user.orieon.in"

    # ── Auth / Password policy ───────────────────────────────────────────
    MIN_PASSWORD_LENGTH: int = 8
    MAX_PASSWORD_LENGTH: int = 128
    REQUIRE_PASSWORD_UPPERCASE: bool = True
    REQUIRE_PASSWORD_LOWERCASE: bool = True
    REQUIRE_PASSWORD_DIGIT: bool = True
    REQUIRE_PASSWORD_SYMBOL: bool = True
    VERIFICATION_CODE_LENGTH: int = 6

    # ── HMAC verification (must match the key derived in Rust client) ────
    REVIEW_HMAC_KEY: str = ""
    # Max age for signed requests (seconds) — reject anything older
    REVIEW_MAX_AGE_SECONDS: int = 60

    # ── Redis (Upstash) — rate limiting, caches, payment SSE queue ───────
    # rediss:// URL from the Upstash dashboard. Leave empty to run without
    # Redis (falls back to allow-all rate limiting + no caching — fine for
    # local dev, NOT fine for a multi-instance prod deployment).
    REDIS_URL: str = ""

    # ── Cloudflare R2 (image/file storage) ──────────────────────────────
    R2_ACCOUNT_ID: str = ""
    R2_ACCESS_KEY_ID: str = ""
    R2_SECRET_ACCESS_KEY: str = ""
    R2_BUCKET_NAME: str = "orieon-cdn"
    R2_PUBLIC_URL: str = ""  # e.g. https://cdn.orieon.in

    # ── Feature toggles ──────────────────────────────────────────────────
    ENFORCE_CLIENT_HEADER: bool = False   # require X-Orieon-App-Version on sensitive endpoints
    ENABLE_SIGNUPS: bool = True           # close registrations without a redeploy
    MAINTENANCE_MODE: bool = False        # 503 all payment endpoints
    ENABLE_RAZORPAY: bool = True          # disable India payments independently
    ENABLE_PADDLE: bool = True            # disable international payments independently
    ENABLE_EMAIL_SENDING: bool = True     # false = log but don't send (saves Resend quota)
    ENABLE_DISCORD_ALERTS: bool = True    # false = silence all Discord webhooks
    ENABLE_RATE_LIMITING: bool = True     # kill switch for rate limiter
    ENABLE_CONTACT_FORM: bool = True      # false = reject contact form (spam wave)
    ENABLE_TELEMETRY: bool = True         # false = stop accepting tamper/benchmark reports
    LOG_LEVEL: str = "INFO"              # DEBUG / INFO / WARNING / ERROR

    # ── Issue reports ────────────────────────────────────────────────────
    ISSUES_PER_DEVICE_PER_DAY_DB: int = 5  # DB-level check (in addition to rate limiter)

    # ── Rate limits (all configurable via .env) ──────────────────────────
    # Format: max_requests, window_seconds
    RL_SIGNUP_MAX: int = 10
    RL_SIGNUP_WINDOW: int = 300
    RL_SIGNUP_PER_DEVICE_MAX: int = 5
    RL_SIGNUP_PER_DEVICE_WINDOW: int = 86400
    RL_LOGIN_MAX: int = 20
    RL_LOGIN_WINDOW: int = 300
    RL_LOGIN_PER_DEVICE_MAX: int = 15
    RL_LOGIN_PER_DEVICE_WINDOW: int = 300
    RL_VERIFY_EMAIL_MAX: int = 10
    RL_VERIFY_EMAIL_WINDOW: int = 300
    RL_VERIFY_EMAIL_PER_EMAIL_MAX: int = 5
    RL_VERIFY_EMAIL_PER_EMAIL_WINDOW: int = 600
    RL_FORGOT_PASSWORD_MAX: int = 5
    RL_FORGOT_PASSWORD_WINDOW: int = 600
    RL_RESET_PASSWORD_MAX: int = 8
    RL_RESET_PASSWORD_WINDOW: int = 600
    RL_RESET_PASSWORD_PER_EMAIL_MAX: int = 5
    RL_RESET_PASSWORD_PER_EMAIL_WINDOW: int = 600
    RL_FEEDBACK_MAX: int = 3
    RL_FEEDBACK_WINDOW: int = 3600
    RL_FEEDBACK_PER_DEVICE_MAX: int = 5
    RL_FEEDBACK_PER_DEVICE_WINDOW: int = 86400
    RL_ISSUES_MAX: int = 5
    RL_ISSUES_WINDOW: int = 3600
    RL_ISSUES_PER_DEVICE_MAX: int = 5
    RL_ISSUES_PER_DEVICE_WINDOW: int = 86400
    RL_PAYMENT_CREATE_MAX: int = 10
    RL_PAYMENT_CREATE_WINDOW: int = 600
    RL_PAYMENT_VERIFY_MAX: int = 10
    RL_PAYMENT_VERIFY_WINDOW: int = 600
    RL_ADMIN_LOGIN_MAX: int = 5
    RL_ADMIN_LOGIN_WINDOW: int = 600
    RL_ADMIN_WRITE_MAX: int = 60
    RL_ADMIN_WRITE_WINDOW: int = 60

    # Defaults (overridable via admin /settings)
    DEFAULT_FREE_TRIAL_MONTHS: int = 1
    DEFAULT_MAX_DEVICES: int = 5
    DEFAULT_PREMIUM_DAYS: int = 365
    DEFAULT_MAX_TRIAL_DEVICES_PER_HWID: int = 5

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}

    def validate_production(self):
        """Call on startup — refuse to start in prod with default secrets."""
        if self.DEPLOYMENT_ENV != "prod":
            return
        INSECURE = ["change-me-in-production", "change-me-admin-key", "change-me-cron-secret", "dev-session-secret-change-in-prod", "dev-admin-key-change-in-prod"]
        if self.SESSION_SECRET in INSECURE:
            raise RuntimeError("FATAL: SESSION_SECRET has a default value. Set a secure random string in .env for production.")
        if self.ADMIN_API_KEY in INSECURE:
            raise RuntimeError("FATAL: ADMIN_API_KEY has a default value. Set a secure random string in .env for production.")
        if self.CRON_SECRET in INSECURE:
            raise RuntimeError("FATAL: CRON_SECRET has a default value. Set a secure random string in .env for production.")
        if len(self.SESSION_SECRET) < 32:
            raise RuntimeError("FATAL: SESSION_SECRET is too short. Use at least 32 characters.")
        if not self.REVIEW_HMAC_KEY:
            raise RuntimeError("FATAL: REVIEW_HMAC_KEY is not set. Set it in .env for production.")
        if self.DEV_FORCE_COUNTRY:
            raise RuntimeError("FATAL: DEV_FORCE_COUNTRY is set in production. Remove it from .env.")
        if self.ADMIN_DEFAULT_PASSWORD in INSECURE or self.ADMIN_DEFAULT_PASSWORD == "change-me-admin-password":  # nosec B105
            raise RuntimeError("FATAL: ADMIN_DEFAULT_PASSWORD has a default value. Set a secure password in .env for production.")


settings = Settings()
