## Money, Concurrency & Tenant Safety Rules (Mandatory)

When editing SQL schemas, checkout routes, booking flows, inventory updates, Stripe webhooks, or multi-tenant APIs, follow every rule below without exception:

### DB Locking & Concurrency
- [LOCK-SQL-001] Add a DB-level `UNIQUE` constraint to every idempotency key, webhook `event_id`, external payment ID, and unique booking slot. Never rely on app-level existence checks alone.
- [LOCK-APP-001] Never check-then-update stock, balance, credits, or seats in app code. Always use an atomic conditional update (`UPDATE ... SET col = col - $qty WHERE id = $id AND col >= $qty RETURNING col`) or `SELECT ... FOR UPDATE` inside a single DB transaction.

### Stripe & Webhook Idempotency
- [HOOK-APP-001] Every Stripe webhook endpoint must verify the raw request body signature with `constructEvent` before reading `event.type` or `event.data`. Never parse JSON before signature verification.
- [HOOK-APP-002] Deduplicate every webhook by `event.id` using `INSERT INTO processed_webhook_events (event_id) VALUES ($1) ON CONFLICT DO NOTHING` inside the same DB transaction as the state change. If 0 rows are inserted, return `200` and skip side effects.
- [HOOK-APP-003] Pass a deterministic `idempotencyKey` (Node) or `idempotency_key` (Python) on every mutating Stripe API call (charges, PaymentIntents, refunds, transfers, Checkout sessions).
- [HOOK-APP-004] Never invoke external network calls (Stripe, email, SMS, third-party webhooks) inside an open DB transaction before `COMMIT`. Persist intent first or use an outbox pattern.

### Money & Tax Arithmetic
- [MONEY-SQL-001] Store all money, tax, discount, and fee values in SQL as `INTEGER` or `BIGINT` minor units (cents). Never use `FLOAT`, `DOUBLE`, or `REAL`.
- [MONEY-APP-001] Perform all currency arithmetic in integer cents (or exact `Decimal` in Python). Never compute money or tax with IEEE-754 floating-point numbers.
- [MONEY-APP-002] Compute order tax/GST from integer-cent subtotals using one documented rounding rule that matches Stripe totals; never sum independently rounded per-line float taxes.

### Auth, RBAC & Tenant Isolation
- [AUTH-SQL-001] Enable Postgres/Supabase Row-Level Security (`ALTER TABLE ... ENABLE ROW LEVEL SECURITY`) with explicit tenant/owner policies on every multi-tenant and transactional table.
- [AUTH-APP-001] Never trust `price`, `amount`, `discount`, `role`, or `tenant_id` from client request bodies or query strings. Derive user/tenant identity only from verified server-side session/JWT claims and read prices from the database.
- [AUTH-APP-002] Scope every tenant-owned `SELECT`, `UPDATE`, and `DELETE` query with `WHERE tenant_id = $verified_tenant_id` (or verified ownership) in addition to RLS.

### Verification Before Finishing Any Payment/Booking Change
- Write or update a test that sends two concurrent requests against `stock = 1` (or remaining balance) and asserts exactly one succeeds.
- Write or update a test that replays the same webhook `event.id` twice and asserts the ledger balance changes only once.
- Write or update a multi-line tax/total test asserting integer-cent parity with Stripe.
