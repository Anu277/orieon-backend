# Alembic Database Migration Guide for Orieon

## What is Alembic?

Alembic tracks changes to your database schema (tables, columns, indexes) like git tracks code changes. Without it, if you add a new column to `models.py`, your existing database won't update — you'd have to manually write SQL or recreate the entire database (losing all data).

Alembic solves this by generating migration scripts that safely modify your database.

---

## First-Time Setup (Do This Once)

Your database already has tables created by `Base.metadata.create_all()`. You need to tell Alembic "the database is already at this state" so it doesn't try to recreate everything.

```bash
cd MAWPI-player/backend
alembic stamp 0001
```

This marks your database as being at the initial migration (`0001_initial_schema`). Now Alembic knows the starting point.

---

## Daily Workflow

### When you change models.py

Every time you add, remove, or modify something in `models.py`, follow these 2 steps:

**Step 1: Generate a migration**

```bash
alembic revision --autogenerate -m "describe what you changed"
```

Examples:
```bash
alembic revision --autogenerate -m "add phone column to users"
alembic revision --autogenerate -m "add coupon_codes table"
alembic revision --autogenerate -m "remove is_blocked from devices"
alembic revision --autogenerate -m "add index on telemetry device_id"
```

This creates a new file in `alembic/versions/` with the SQL changes. **Always review this file** before applying — Alembic sometimes misses things or generates unnecessary operations.

**Step 2: Apply to database**

```bash
alembic upgrade head
```

Done. Your database now matches your models.

---

## Common Scenarios

### Add a new column

```python
# models.py — add to User class:
phone = Column(String(20), nullable=True)
```

```bash
alembic revision --autogenerate -m "add phone to users"
alembic upgrade head
```

Generated SQL: `ALTER TABLE users ADD COLUMN phone VARCHAR(20)`

### Add a new table

```python
# models.py — add new class:
class CouponCode(Base):
    __tablename__ = "coupon_codes"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    code = Column(String(50), unique=True, nullable=False)
    discount_percent = Column(Integer, nullable=False)
    expires_at = Column(DateTime, nullable=True)
```

```bash
alembic revision --autogenerate -m "add coupon_codes table"
alembic upgrade head
```

### Remove a column

```python
# models.py — delete the line:
# phone = Column(String(20), nullable=True)  <-- remove this
```

```bash
alembic revision --autogenerate -m "remove phone from users"
alembic upgrade head
```

### Rename a column

Alembic CANNOT auto-detect renames — it sees "remove old + add new". You need to manually edit the generated migration:

```python
# In the generated migration file, replace:
op.drop_column('users', 'phone')
op.add_column('users', sa.Column('phone_number', sa.String(20)))

# With:
op.alter_column('users', 'phone', new_column_name='phone_number')
```

### Change column type

```python
# models.py — change String(20) to String(50):
phone = Column(String(50), nullable=True)
```

```bash
alembic revision --autogenerate -m "increase phone length to 50"
alembic upgrade head
```

---

## Useful Commands

### Check current database version
```bash
alembic current
```

### See migration history
```bash
alembic history
```

### See what's pending (not yet applied)
```bash
alembic history --indicate-current
```

### Undo the last migration
```bash
alembic downgrade -1
```

### Undo ALL migrations (back to empty database)
```bash
alembic downgrade base
```

### Apply up to a specific migration
```bash
alembic upgrade 0002
```

### Generate SQL without executing (preview)
```bash
alembic upgrade head --sql
```

---

## Working with Production vs Test

Alembic uses the same `DEPLOYMENT_ENV` environment variable as the app:

- `DEPLOYMENT_ENV=test` → uses `DATABASE_URL_TEST`
- `DEPLOYMENT_ENV=prod` → uses `DATABASE_URL_PROD`

To run migrations on production:
```bash
DEPLOYMENT_ENV=prod alembic upgrade head
```

On Windows:
```bash
set DEPLOYMENT_ENV=prod
alembic upgrade head
```

---

## Troubleshooting

### "Target database is not up to date"
Your database is behind. Run:
```bash
alembic upgrade head
```

### "Can't locate revision"
The migration file was deleted but the database still references it. Fix:
```bash
alembic stamp head
```

### Autogenerate creates an empty migration
This means your models match the database — nothing to migrate. Delete the empty file.

### Autogenerate misses a change
Some things Alembic can't auto-detect:
- Column renames (sees drop + add instead)
- Changes to column constraints (CHECK, etc.)
- Table renames
- Custom SQL types

For these, create an empty migration and write it manually:
```bash
alembic revision -m "rename phone to phone_number"
```

Then edit the generated file:
```python
def upgrade():
    op.alter_column('users', 'phone', new_column_name='phone_number')

def downgrade():
    op.alter_column('users', 'phone_number', new_column_name='phone')
```

### Migration fails halfway
If a migration partially applies and fails, your DB is in a broken state. Fix the issue in the migration file, then:
```bash
alembic downgrade -1
alembic upgrade head
```

---

## File Structure

```
backend/
  alembic.ini              # Alembic config (don't need to edit)
  alembic/
    env.py                 # Connects Alembic to your database (don't need to edit)
    script.py.mako         # Template for new migrations (don't need to edit)
    versions/
      2026_03_28_..._0001_initial_schema.py   # First migration (all 18 tables)
      # Future migrations appear here automatically
```

---

## Golden Rules

1. **Never edit models.py on production without a migration** — the app won't crash, but new columns won't exist
2. **Always review autogenerated migrations** before running `upgrade head`
3. **Never delete migration files** that have been applied to any database
4. **Commit migration files to git** — they're part of your codebase
5. **Run migrations before deploying** new code that uses new columns/tables
6. **Test migrations on test DB first** before running on production
