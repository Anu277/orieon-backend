# Orieon Database Architecture

**Engine:** PostgreSQL (Neon managed)
**ORM:** SQLAlchemy 2.x (async)
**All PKs:** UUID v4

---

## Entity Relationship Diagram

```
┌──────────────┐       ┌──────────────┐       ┌──────────────────┐
│    users     │──1:N──│   devices    │       │ activation_codes │
│              │       │              │       │                  │
│  id (PK)     │       │  id (PK)     │       │  id (PK)         │
│  email       │       │  user_id(FK) │       │  code            │
│  password_   │       │  hardware_id │       │  tier             │
│    hash      │       │  device_name │       │  duration_days    │
│  name        │       │  bios_serial │       │  redeemed_by(FK)──┼──→ users.id
│  country     │       │  os_machine_ │       │  redeemed_at      │
│  email_      │       │    guid      │       │  source           │
│    verified  │       │  cpu_model   │       │  payment_id       │
│  verification│       │  gpu_name    │       │  created_at       │
│    _code     │       │  ram_mb      │       └──────────────────┘
│  first_login │       │  registered_ │
│  last_login  │       │    at        │
│  signup_ip   │       │  last_seen   │
│  last_login_ │       │  last_ip     │
│    ip        │       │              │
│  geo_country │       │  UQ(user_id, │
│  geo_city    │       │  hardware_id)│
│  created_at  │       └──────────────┘
│  updated_at  │
│              │       ┌──────────────┐
│              │──1:N──│   licenses   │
│              │       │              │
└──────────────┘       │  id (PK)     │
                       │  user_id(FK) │──→ users.id (CASCADE)
                       │  license_key │
                       │  tier        │
                       │  issued_at   │
                       │  expires_at  │
                       │  hardware_id │
                       │  is_revoked  │
                       │  is_original │
                       │  activation_ │
                       │   code_id(FK)│──→ activation_codes.id
                       └──────────────┘

┌──────────────────┐
│    payments      │
│                  │
│  id (PK)         │
│  user_id(FK)     │──→ users.id (SET NULL)
│  user_email      │
│  hardware_id     │
│  razorpay_       │
│    order_id      │
│  razorpay_       │
│    payment_id    │
│  plan            │
│  amount          │
│  currency        │
│  status          │  (created/captured/failed/refunded)
│  activation_code │
│  license_id(FK)  │──→ licenses.id
│  ip_address      │
│  created_at      │
│  captured_at     │
└──────────────────┘
```

```
┌──────────────┐       ┌──────────────────┐       ┌──────────────────┐
│  telemetry   │       │ benchmark_results│       │  notifications   │
│              │       │                  │       │                  │
│  id (PK)     │       │  id (PK)         │       │  id (PK)         │
│  user_id(FK) │──→    │  user_id(FK)     │──→    │  title           │
│  hardware_id │       │  hardware_id     │       │  message          │
│  event_type  │       │  cpu_model       │       │  type             │
│  payload     │       │  gpu_name        │       │  target           │
│    (JSONB)   │       │  gpu_vram_mb     │       │  target_user_id   │
│  client_date │       │  ram_mb          │       │  created_at       │
│  server_date │       │  whisper_small_  │       │  expires_at       │
│  ip_address  │       │    rtf           │       └──────────────────┘
└──────────────┘       │  whisper_medium_ │
                       │    rtf           │
                       │  llm_tokens_     │
                       │    per_sec       │
                       │  benchmark_date  │
                       └──────────────────┘
```

```
┌──────────────────┐   ┌──────────────────┐   ┌──────────────────┐
│  issue_reports   │   │     reviews      │   │ security_alerts  │
│                  │   │                  │   │                  │
│  id (PK)         │   │  id (PK)         │   │  id (PK)         │
│  device_id       │   │  device_id (UQ)  │   │  alert_type      │
│  category        │   │  rating          │   │  severity        │
│  description     │   │  review          │   │  source_ip       │
│  context         │   │  feedback        │   │  device_id       │
│  logs            │   │  client_         │   │  endpoint        │
│  client_         │   │    timestamp     │   │  details         │
│    timestamp     │   │  created_at      │   │  request_body    │
│  created_at      │   │  ip_address      │   │  created_at      │
│  ip_address      │   └──────────────────┘   │  resolved        │
│  resolved        │                          └──────────────────┘
└──────────────────┘

┌──────────────────┐
│    settings      │
│                  │
│  key (PK)        │
│  value           │
│  updated_at      │
└──────────────────┘
```

---

## Tables Summary

| Table | Rows grow | Linked to | Purpose |
|-------|-----------|-----------|---------|
| **users** | Per signup | — (root) | User accounts, auth, geo |
| **devices** | Per user+device pair | users (CASCADE) | Hardware fingerprints, last IP |
| **licenses** | Per activation/login | users (CASCADE), activation_codes | RSA-signed license keys |
| **activation_codes** | Per payment/admin | users (redeemed_by) | ORIEON-XXXX-XXXX codes |
| **plans** | Admin-managed | — | Pricing plans (amount, currency, duration, tier) |
| **payments** | Per payment attempt | users (SET NULL), licenses | Razorpay transactions, email, device, status |
| **telemetry** | Per app_start ping | users (nullable) | App opens, system info |
| **benchmark_results** | Per benchmark run | users (nullable) | Whisper RTF, LLM tok/s |
| **notifications** | Admin-created | users (target, nullable) | In-app announcements |
| **issue_reports** | Per user report | — (device_id only) | Bug reports + log files |
| **reviews** | 1 per device ever | — (device_id, unique) | Star ratings + feedback |
| **security_alerts** | Per security event | — | Tamper, brute force, rate limit |
| **settings** | Admin key-value | — | FREE_TRIAL_MONTHS, MAX_DEVICES, etc. |

---

## Foreign Key Relationships

```
users.id  ──→  devices.user_id                (1:N, CASCADE delete)
users.id  ──→  licenses.user_id               (1:N, CASCADE delete)
users.id  ──→  payments.user_id               (1:N, SET NULL on delete)
users.id  ──→  activation_codes.redeemed_by   (1:N, nullable)
users.id  ──→  telemetry.user_id              (1:N, nullable)
users.id  ──→  benchmark_results.user_id      (1:N, nullable)
activation_codes.id ──→ licenses.activation_code_id  (1:1, nullable)
licenses.id ──→ payments.license_id            (1:1, nullable)
```

**Cascade behavior:** Deleting a user cascades to all their devices and licenses. Payments are SET NULL (payment history preserved even if user is deleted). Activation codes, telemetry, and benchmarks retain the FK but don't cascade.

---

## Indexes

| Table | Column(s) | Type |
|-------|-----------|------|
| users | email | UNIQUE |
| devices | hardware_id | INDEX |
| devices | (user_id, hardware_id) | UNIQUE CONSTRAINT |
| activation_codes | code | UNIQUE |
| benchmark_results | hardware_id | INDEX |
| issue_reports | device_id | INDEX |
| reviews | device_id | UNIQUE |
| payments | user_id | INDEX |
| payments | user_email | INDEX |
| payments | razorpay_order_id | INDEX |
| payments | razorpay_payment_id | INDEX |
| security_alerts | alert_type | INDEX |

---

## Column Types Reference

| Type | Used for |
|------|----------|
| `UUID` | All primary keys, foreign keys |
| `String(N)` | Email, names, hardware IDs, IP addresses, codes |
| `Text` | License keys, logs, review text, alert details |
| `Boolean` | email_verified, is_revoked, resolved |
| `Integer` | RAM, VRAM, duration_days |
| `Float` | RTF scores, tokens/sec |
| `DateTime(tz)` | All timestamps (UTC) |
| `JSONB` | Telemetry payload (PostgreSQL-specific) |
