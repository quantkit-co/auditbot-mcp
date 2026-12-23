"""Static & structural audit rules across SQL, Node/TS, and Python/FastAPI."""

import re
from typing import Dict, List, Set, Tuple

from .models import CATEGORIES, Finding

SENSITIVE_TABLES = {
    "orders",
    "payments",
    "invoices",
    "inventory_items",
    "tenant_wallets",
    "wallets",
    "bookings",
    "customers",
    "transactions",
}

IDEMPOTENCY_COL_RE = re.compile(
    r"\b(idempotency_key|payment_intent_id|stripe_payment_intent_id|event_id|stripe_event_id|checkout_session_id)\b",
    re.IGNORECASE,
)

MONEY_COL_RE = re.compile(
    r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+(FLOAT|DOUBLE(?:\s+PRECISION)?|REAL)\b",
    re.IGNORECASE,
)

MONEY_NAME_HINT_RE = re.compile(
    r"(price|amount|total|subtotal|tax|gst|vat|discount|fee|balance|refund|cost|revenue)",
    re.IGNORECASE,
)

CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*?)\)\s*;",
    re.IGNORECASE | re.DOTALL,
)

UNIQUE_INDEX_RE = re.compile(
    r"CREATE\s+UNIQUE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[a-zA-Z_][a-zA-Z0-9_]*\s+ON\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]+)\)",
    re.IGNORECASE,
)

ENABLE_RLS_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
    re.IGNORECASE,
)

CREATE_POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+[^\s]+\s+ON\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\b",
    re.IGNORECASE,
)


# The three patterns below were single regexes such as `SELECT\b[^;"'`]*col[^;"'`]*FROM`,
# which backtrack cubically: a 16 KiB crafted file hung the scanner. These walk
# each quote/semicolon-delimited segment once per step instead.
SQL_SEGMENT_RE = re.compile(r"[^;\"'`]+")
_STOCK_COLS = r"(stock|balance|qty|quantity|available_seats|credits)"
SELECT_HEAD_RE = re.compile(r"SELECT\b", re.IGNORECASE)
UPDATE_HEAD_RE = re.compile(r"UPDATE\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+SET\s+", re.IGNORECASE)
STOCK_COL_RE = re.compile(rf"\b{_STOCK_COLS}\b", re.IGNORECASE)
FROM_RE = re.compile(r"\bFROM\s+[a-zA-Z_]", re.IGNORECASE)
WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)
STOCK_GUARD_RE = re.compile(rf"\b{_STOCK_COLS}\s*>=", re.IGNORECASE)
QUERY_VERB_RE = re.compile(r"\b(?:SELECT|UPDATE|DELETE)\b", re.IGNORECASE)
TENANT_TABLE_RE = re.compile(
    r"\b(?:FROM|INTO|UPDATE)\s+(orders|payments|bookings|invoices|tenant_wallets|wallets|inventory_items)\b",
    re.IGNORECASE,
)


def _find_chain(block: str, head: re.Pattern, *steps: re.Pattern):
    """Return (head match, segment end) where `steps` follow `head` in order."""
    for segment in SQL_SEGMENT_RE.finditer(block):
        head_match = head.search(block, segment.start(), segment.end())
        if not head_match:
            continue
        pos = head_match.end()
        for step in steps:
            found = step.search(block, pos, segment.end())
            if not found:
                break
            pos = found.end()
        else:
            return head_match, segment.end()
    return None


def _tenant_queries(block: str):
    """Yield (start, table, where clause) for queries on tenant-owned tables."""
    for segment in SQL_SEGMENT_RE.finditer(block):
        end = segment.end()
        verb = QUERY_VERB_RE.search(block, segment.start(), end)
        if not verb:
            continue
        where = None
        for found in WHERE_RE.finditer(block, verb.end(), end):
            if found.end() < end:
                where = found
        if not where:
            continue
        tables = TENANT_TABLE_RE.findall(block, verb.end(), where.start())
        if tables:
            yield verb.start(), tables[-1].lower(), block[where.end() : end]


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _line_text(lines: List[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def _make_finding(
    findings: List[Finding],
    rule_id: str,
    category: str,
    severity: str,
    title: str,
    rel_path: str,
    line_no: int,
    evidence: str,
    repro_scenario: str,
    fix_prompt: str,
    claude_md_rule: str,
) -> None:
    prefix = {
        "db_locking": "LOCK",
        "webhook_idempotency": "HOOK",
        "money_rounding": "MONEY",
        "auth_rbac_tenant": "AUTH",
    }[category]
    idx = sum(1 for f in findings if f.category == category) + 1
    findings.append(
        Finding(
            id=f"AUD-{prefix}-{idx:03d}",
            rule_id=rule_id,
            category=category,
            category_label=CATEGORIES[category],
            severity=severity,
            title=title,
            file=rel_path,
            line=line_no,
            location=f"{rel_path}:{line_no}",
            evidence=evidence[:220],
            repro_scenario=repro_scenario,
            fix_prompt=fix_prompt,
            claude_md_rule=claude_md_rule,
        )
    )


def scan_sql_files(sql_files: List[Tuple[str, str]]) -> List[Finding]:
    """Run SQL/Postgres/Supabase rules across all collected SQL files."""
    findings: List[Finding] = []
    rls_enabled: Set[str] = set()
    policies_created: Set[str] = set()
    unique_indexes: Dict[str, Set[str]] = {}

    # First pass: collect global RLS, policies, and unique indexes across migrations
    for _, content in sql_files:
        for m in ENABLE_RLS_RE.finditer(content):
            rls_enabled.add(m.group(1).lower())
        for m in CREATE_POLICY_RE.finditer(content):
            policies_created.add(m.group(1).lower())
        for m in UNIQUE_INDEX_RE.finditer(content):
            tbl = m.group(1).lower()
            cols = {c.strip().strip('"').lower() for c in m.group(2).split(",")}
            unique_indexes.setdefault(tbl, set()).update(cols)

    # Second pass: inspect CREATE TABLE definitions
    for rel_path, content in sql_files:
        lines = content.splitlines()
        for m in CREATE_TABLE_RE.finditer(content):
            table_name = m.group(1).lower()
            body = m.group(2)
            table_start_line = _line_number(content, m.start())

            # Collect table-level UNIQUE(...) constraints
            table_uniques: Set[str] = set(unique_indexes.get(table_name, set()))
            for uq in re.finditer(r"UNIQUE\s*\(([^)]+)\)", body, re.IGNORECASE):
                for col in uq.group(1).split(","):
                    table_uniques.add(col.strip().strip('"').lower())
            for pk in re.finditer(r"PRIMARY\s+KEY\s*\(([^)]+)\)", body, re.IGNORECASE):
                for col in pk.group(1).split(","):
                    table_uniques.add(col.strip().strip('"').lower())

            body_offset = m.start(2)
            pos_cursor = 0
            for raw_line in body.splitlines(keepends=True):
                stripped = raw_line.strip()
                if stripped and not stripped.startswith("--"):
                    abs_pos = body_offset + pos_cursor
                    ln = _line_number(content, abs_pos)

                    # MONEY-SQL-001: FLOAT / DOUBLE / REAL on money columns
                    mm = MONEY_COL_RE.match(stripped)
                    if mm and MONEY_NAME_HINT_RE.search(mm.group(1)):
                        col_name, col_type = mm.group(1), mm.group(2).upper()
                        _make_finding(
                            findings,
                            "MONEY-SQL-001",
                            "money_rounding",
                            "CRITICAL",
                            f"Floating-point SQL column `{table_name}.{col_name}` ({col_type})",
                            rel_path,
                            ln,
                            stripped,
                            (
                                f"Store $19.99 or 8.25% tax in `{col_name} {col_type}` and sum 1,000 rows: "
                                "binary IEEE-754 drift produces $0.01-$0.03 reconciliation breaks against Stripe."
                            ),
                            (
                                f"Migrate `{table_name}.{col_name}` from `{col_type}` to `BIGINT` integer cents "
                                f"(e.g. `{col_name}_cents BIGINT NOT NULL`) or `NUMERIC(12,2)` for tax rates, "
                                "and update read/write queries to pass integer cents."
                            ),
                            "SQL schemas must store all money/tax/fee values as INTEGER/BIGINT cents (never FLOAT, DOUBLE, or REAL).",
                        )

                    # LOCK-SQL-001: idempotency/payment/event keys without UNIQUE
                    km = IDEMPOTENCY_COL_RE.search(stripped)
                    if km and not stripped.upper().startswith(("UNIQUE", "PRIMARY", "CONSTRAINT")):
                        key_col = km.group(1).lower()
                        has_inline_unique = bool(re.search(r"\b(UNIQUE|PRIMARY\s+KEY)\b", stripped, re.IGNORECASE))
                        if not has_inline_unique and key_col not in table_uniques:
                            _make_finding(
                                findings,
                                "LOCK-SQL-001",
                                "db_locking",
                                "HIGH",
                                f"Missing UNIQUE constraint on `{table_name}.{key_col}`",
                                rel_path,
                                ln,
                                stripped,
                                (
                                    f"Two concurrent retries carrying the same `{key_col}` both insert rows into "
                                    f"`{table_name}`, creating duplicate charges/orders."
                                ),
                                (
                                    f"Add a `UNIQUE` constraint on `{table_name}({key_col})` (or composite `UNIQUE(tenant_id, {key_col})`) "
                                    "and handle conflicts with `ON CONFLICT DO NOTHING`."
                                ),
                                f"Every idempotency_key, payment_intent_id, and webhook event_id column must enforce a DB UNIQUE constraint.",
                            )
                pos_cursor += len(raw_line)

            # AUTH-SQL-001: Missing RLS + policy on multi-tenant/transactional tables
            if table_name in SENSITIVE_TABLES:
                has_rls = table_name in rls_enabled
                has_policy = table_name in policies_created
                if not (has_rls and has_policy):
                    _make_finding(
                        findings,
                        "AUTH-SQL-001",
                        "auth_rbac_tenant",
                        "HIGH",
                        f"Table `{table_name}` missing Postgres/Supabase RLS policy",
                        rel_path,
                        table_start_line,
                        _line_text(lines, table_start_line),
                        (
                            f"Any query using an anon/authenticated Supabase client or missing a WHERE clause can read/mutate "
                            f"cross-tenant rows in `{table_name}`."
                        ),
                        (
                            f"Add `ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;` and a strict `CREATE POLICY` "
                            f"scoping SELECT/INSERT/UPDATE/DELETE to `tenant_id = auth.jwt() ->> 'tenant_id'`."
                        ),
                        "Enable Postgres Row Level Security (`ENABLE ROW LEVEL SECURITY` + tenant policy) on every transactional/tenant table.",
                    )

    return findings


def _split_handlers(content: str, ext: str) -> List[Tuple[int, str]]:
    """Split TS/JS or Python source into handler/function blocks (start_line, block_text)."""
    lines = content.splitlines()
    if ext == ".py":
        starts = [i for i, ln in enumerate(lines) if re.match(r"^\s*(?:async\s+)?def\s+[a-zA-Z_]", ln)]
    else:
        starts = [
            i
            for i, ln in enumerate(lines)
            if re.search(
                r"(?:export\s+(?:async\s+)?function\s+|(?:app|router)\.(?:post|put|patch|delete|get)\s*\(|(?:async\s+)?function\s+[a-zA-Z_])",
                ln,
            )
        ]

    if not starts:
        return [(1, content)]

    blocks: List[Tuple[int, str]] = []
    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else len(lines)
        blocks.append((start + 1, "\n".join(lines[start:end])))
    return blocks


def scan_app_file(rel_path: str, content: str, ext: str) -> List[Finding]:
    """Run Node/TS and Python/FastAPI audit rules on one source file."""
    findings: List[Finding] = []
    lines = content.splitlines()
    blocks = _split_handlers(content, ext)

    # Track per-(rule_id, line_no) to avoid duplicate emissions
    seen: Set[Tuple[str, int]] = set()

    def emit(
        rule_id: str,
        category: str,
        severity: str,
        title: str,
        line_no: int,
        repro: str,
        fix_prompt: str,
        claude_rule: str,
    ) -> None:
        key = (rule_id, line_no)
        if key in seen:
            return
        seen.add(key)
        _make_finding(
            findings,
            rule_id,
            category,
            severity,
            title,
            rel_path,
            line_no,
            _line_text(lines, line_no),
            repro,
            fix_prompt,
            claude_rule,
        )

    for block_start, block in blocks:
        block_lines = block.splitlines()

        # 1. LOCK-APP-001: Non-atomic read-modify-write on stock/balance/seats/qty
        select_chain = _find_chain(block, SELECT_HEAD_RE, STOCK_COL_RE, FROM_RE)
        update_chain = _find_chain(block, UPDATE_HEAD_RE, STOCK_COL_RE)
        if select_chain and update_chain:
            has_for_update = bool(re.search(r"\bFOR\s+UPDATE\b", block, re.IGNORECASE))
            has_atomic_guard = bool(
                _find_chain(block, UPDATE_HEAD_RE, WHERE_RE, STOCK_GUARD_RE)
            )
            if not has_for_update and not has_atomic_guard:
                select_match = select_chain[0]
                update_match, segment_end = update_chain
                ln = block_start + _line_number(block, select_match.start()) - 1
                tbl = update_match.group(1)
                # Last stock column in the statement, as the greedy regex reported.
                col = STOCK_COL_RE.findall(block, update_match.end(), segment_end)[-1]
                emit(
                    "LOCK-APP-001",
                    "db_locking",
                    "CRITICAL",
                    f"Non-atomic read-modify-write race on `{tbl}.{col}`",
                    ln,
                    (
                        f"With `{col} = 1`, two parallel requests both pass the `SELECT {col}` check before either "
                        f"runs `UPDATE {tbl} SET {col} = ...`, overselling inventory to `-1`."
                    ),
                    (
                        f"Replace the separate SELECT + UPDATE on `{tbl}.{col}` with a single atomic conditional statement: "
                        f"`UPDATE {tbl} SET {col} = {col} - $1 WHERE id = $2 AND tenant_id = $3 AND {col} >= $1 RETURNING {col}` "
                        f"(or lock the row with `SELECT ... FOR UPDATE` inside a DB transaction) and return 409 if 0 rows updated."
                    ),
                    "Never check-then-update stock, balance, or seats in app code; use `UPDATE ... WHERE col >= amount` or `SELECT ... FOR UPDATE` inside a transaction.",
                )

        # 2. HOOK-APP-001 & HOOK-APP-002: Stripe webhook signature & event.id dedupe
        is_webhook_block = bool(
            re.search(
                r"(webhook|stripe-signature|payment_intent\.succeeded|checkout\.session\.completed|invoice\.paid)",
                block,
                re.IGNORECASE,
            )
        )
        if is_webhook_block:
            if not re.search(r"\bconstruct(?:_)?[Ee]vent\s*\(", block):
                emit(
                    "HOOK-APP-001",
                    "webhook_idempotency",
                    "CRITICAL",
                    "Stripe webhook handler missing signature verification (`constructEvent`)",
                    block_start,
                    (
                        "An attacker can POST a forged `payment_intent.succeeded` JSON payload directly to the webhook URL "
                        "and mark unpaid orders as paid without touching Stripe."
                    ),
                    (
                        "Verify raw request bytes and the `stripe-signature` header using `stripe.webhooks.constructEvent(rawBody, sig, webhookSecret)` "
                        "(or `stripe.Webhook.construct_event(...)` in Python) before parsing any event fields."
                    ),
                    "Every Stripe webhook endpoint must verify the raw body signature with `constructEvent` before reading `event.type` or `event.data`.",
                )

            has_dedupe = bool(
                re.search(r"ON\s+CONFLICT\s*\([^)]*event_id[^)]*\)\s*DO\s+NOTHING", block, re.IGNORECASE)
                or re.search(r"\b(webhook_events|processed_events|stripe_events)\b", block, re.IGNORECASE)
            )
            if not has_dedupe:
                emit(
                    "HOOK-APP-002",
                    "webhook_idempotency",
                    "CRITICAL",
                    "Webhook handler missing `event.id` deduplication store",
                    block_start,
                    (
                        "Stripe retries or manual replays of `evt_syn_checkout_001` re-execute wallet credits / order fulfillment, "
                        "double-crediting the tenant balance."
                    ),
                    (
                        "Insert `event.id` into a `webhook_events (event_id PRIMARY KEY)` table via "
                        "`INSERT INTO webhook_events (event_id) VALUES ($1) ON CONFLICT (event_id) DO NOTHING RETURNING event_id` "
                        "inside the same DB transaction, and return 200 immediately if 0 rows were inserted."
                    ),
                    "Deduplicate every webhook using `INSERT ... ON CONFLICT (event_id) DO NOTHING` inside the same transaction as business state changes.",
                )

        # 3. HOOK-APP-003: Outbound Stripe call missing idempotencyKey / idempotency_key
        for sm in re.finditer(
            r"stripe\.(?:paymentIntents|PaymentIntent|refunds|Refund|charges|Charge|transfers|Transfer|checkout\.sessions|checkout\.Session)\.create\s*\(",
            block,
        ):
            call_window = block[sm.start() : sm.start() + 450]
            if not re.search(r"\bidempotency(?:Key|_key)\b", call_window):
                ln = block_start + _line_number(block, sm.start()) - 1
                emit(
                    "HOOK-APP-003",
                    "webhook_idempotency",
                    "HIGH",
                    "Outbound Stripe payment/refund call missing `idempotencyKey`",
                    ln,
                    (
                        "If the HTTP client times out and retries the request, Stripe creates a second PaymentIntent or "
                        "double-refunds the customer."
                    ),
                    (
                        "Pass a deterministic per-operation key (`idempotencyKey: order.idempotencyKey` in Node/TS or "
                        "`idempotency_key=f'refund:{order_id}:{request_id}'` in Python) to the Stripe `.create(...)` call."
                    ),
                    "Every outbound Stripe mutation (`PaymentIntent.create`, `Refund.create`, `Transfer.create`) must pass a deterministic `idempotencyKey`.",
                )

        # 4. HOOK-APP-004: External side effect triggered inside DB transaction before COMMIT
        begin_m = re.search(r"(['\"`]BEGIN['\"`]|\.begin\(|with\s+conn\.transaction\()", block, re.IGNORECASE)
        commit_m = re.search(r"(['\"`]COMMIT['\"`]|\.commit\()", block, re.IGNORECASE)
        if begin_m and commit_m and commit_m.start() > begin_m.end():
            tx_body = block[begin_m.end() : commit_m.start()]
            side_m = re.search(
                r"\b(sendReceipt|send_receipt|sendEmail|send_email|notifyKitchen|notify_kitchen|requests\.post|httpx\.|fetch\()\b",
                tx_body,
            )
            if side_m:
                ln = block_start + _line_number(block, begin_m.end() + side_m.start()) - 1
                emit(
                    "HOOK-APP-004",
                    "webhook_idempotency",
                    "HIGH",
                    f"External side effect `{side_m.group(1)}` executed before DB `COMMIT`",
                    ln,
                    (
                        f"If `COMMIT` fails or rolls back after `{side_m.group(1)}` runs, the customer receives a receipt/fulfillment "
                        "for an order that does not exist in Postgres."
                    ),
                    (
                        f"Move `{side_m.group(1)}` strictly after `COMMIT` succeeds (or enqueue into an outbox table inside the transaction)."
                    ),
                    "Never trigger emails, webhooks, or external API calls inside an open DB transaction before `COMMIT`.",
                )

        # 5. MONEY-APP-001 & MONEY-APP-002: Float money/tax arithmetic & per-line rounding drift
        for i, line in enumerate(block_lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "#", "*")):
                continue
            ln = block_start + i

            # Skip explicit integer-cent basis-point calculations like `(subtotal_cents * tax_bps + 5000) // 10000`
            # or `Math.round((subtotalCents * TAX_BPS) / 10000)`
            is_bps_int_math = bool(
                re.search(r"(?:_cents|Cents)\s*\*\s*(?:tax_bps|TAX_BPS|rate_bps|bps)\b", stripped)
                and re.search(r"(?://\s*10000|/\s*10000)", stripped)
            )
            if not is_bps_int_math:
                has_float_cast = bool(
                    re.search(r"\b(?:Number|parseFloat|float)\s*\(([^)]*)\)", stripped)
                    and re.search(r"\b(?:Number|parseFloat|float)\s*\([^)]*(?:price|amount|total|subtotal|tax|discount|refund|fee)", stripped, re.IGNORECASE)
                    and not re.search(r"\b(?:Number|parseFloat)\s*\([^)]*(?:_cents|Cents)\b", stripped)
                )
                has_float_tax_mul = bool(
                    re.search(r"\b(?:price|amount|total|subtotal|line_?sub|refund_?amt|unit_?price)\b[^;\n]*\*\s*0?\.\d+", stripped, re.IGNORECASE)
                )
                has_dollars_to_cents_mul = bool(
                    re.search(r"\*\s*100\b", stripped) and MONEY_NAME_HINT_RE.search(stripped) and not re.search(r"_cents|Cents", stripped)
                )
                has_cents_to_dollars_div = bool(
                    re.search(r"\b(?:amount_?dollars|dollars|price|total|subtotal)\b[^;\n]*/\s*100\b", stripped, re.IGNORECASE)
                )
                if has_float_cast or has_float_tax_mul or has_dollars_to_cents_mul or has_cents_to_dollars_div:
                    emit(
                        "MONEY-APP-001",
                        "money_rounding",
                        "HIGH",
                        "Floating-point arithmetic on money or tax values",
                        ln,
                        (
                            "IEEE-754 float math (e.g. `subtotal * 0.0825` or `float(amount) * 100`) introduces binary rounding errors "
                            "like `19.99 * 100 = 1998.9999999999998`, causing 1-cent invoice/Stripe mismatches."
                        ),
                        (
                            "Convert all inputs to integer cents at the boundary (`unit_price_cents`) and compute tax via integer basis points: "
                            "`tax_cents = (subtotal_cents * tax_bps + 5000) // 10000` (Python) or `Math.round((subtotalCents * TAX_BPS) / 10000)` (TS)."
                        ),
                        "Perform all money, discount, and tax calculations strictly in integer cents and integer basis points (never JS Number floats or Python float).",
                    )

            # Per-line rounding inside a loop (exclude order-level basis-point integer math)
            if (
                not is_bps_int_math
                and re.search(r"\b(?:round|Math\.round)\s*\([^)]*(?:tax|rate|vat|gst|0?\.\d+)", stripped, re.IGNORECASE)
                and re.search(r"(?:tax|vat|gst)", stripped, re.IGNORECASE)
            ):
                cur_indent = len(line) - len(line.lstrip())
                inside_loop = False
                for back in range(i - 1, max(-1, i - 30), -1):
                    bline = block_lines[back]
                    bstripped = bline.strip()
                    if not bstripped or bstripped.startswith(("//", "#")):
                        continue
                    bindent = len(bline) - len(bline.lstrip())
                    if bindent < cur_indent:
                        if re.search(r"\bfor\s*\(|\bfor\s+\w+\s+in\b|\.map\s*\(|\.forEach\s*\(", bstripped):
                            inside_loop = True
                        break
                if inside_loop:
                    emit(
                        "MONEY-APP-002",
                        "money_rounding",
                        "MEDIUM",
                        "Per-line tax rounding inside item loop causes order-total penny drift",
                        ln,
                        (
                            "Rounding 8.25% tax per line item on a 3-item cart ($9.50, $10.47, $16.99) yields $3.04 tax, "
                            "drifting $0.01 below the order-level tax of $3.05."
                        ),
                        (
                            "Sum all line item subtotals in integer cents first, then compute and round tax once at the order level "
                            "(allocating remainder cents deterministically if per-line reporting is needed)."
                        ),
                        "Never round sales tax/GST per line item inside a loop; sum integer-cent subtotals first and round tax once at the order level.",
                    )

        # 6. AUTH-APP-001: Client-trusted price / discount / role / tenant_id from request body
        for i, line in enumerate(block_lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "#", "*")):
                continue
            ln = block_start + i
            cm = re.search(
                r"\b(?:req\.body|request\.body|body|payload|data)\s*(?:\.|\[\s*['\"])"
                r"(price|unit_price|unitPrice|amount|total|discount|discount_pct|discountPct|role|is_admin|isAdmin|tenantId|tenant_id)\b",
                stripped,
            )
            if cm:
                field_name = cm.group(1)
                emit(
                    "AUTH-APP-001",
                    "auth_rbac_tenant",
                    "CRITICAL",
                    f"Client-trusted `{field_name}` accepted from request body",
                    ln,
                    (
                        f"An attacker intercepts the request and sets `{field_name}` to `0.01` / `100` / `'admin'` / another tenant's ID, "
                        "bypassing pricing, authorization, or tenant boundaries."
                    ),
                    (
                        f"Ignore `{field_name}` from the client request body: derive `tenant_id` and `role` solely from the verified auth session/JWT, "
                        "and look up authoritative `unit_price_cents` and discount eligibility from Postgres."
                    ),
                    "Never trust price, amount, discount, role, or tenant_id from client request bodies; derive identity from verified JWT/session and prices from DB.",
                )

        # 7. AUTH-APP-002: Query or mutation missing tenant_id / ownership scoping
        for start, tbl, where_clause in _tenant_queries(block):
            if re.search(r"\b(?:id|order_id|booking_id|invoice_id)\s*=", where_clause, re.IGNORECASE):
                if not re.search(r"\b(?:tenant_id|org_id|user_id|account_id|owner_id)\b", where_clause, re.IGNORECASE):
                    ln = block_start + _line_number(block, start) - 1
                    emit(
                        "AUTH-APP-002",
                        "auth_rbac_tenant",
                        "CRITICAL",
                        f"Query on `{tbl}` by ID missing `tenant_id` / ownership scoping (IDOR)",
                        ln,
                        (
                            f"Authenticated Tenant A supplies Tenant B's `{tbl}` ID and reads or mutates Tenant B's record "
                            "because the `WHERE` clause only filters by primary key."
                        ),
                        (
                            f"Scope every query and mutation on `{tbl}` with `AND tenant_id = $tenant_id` (sourced from verified auth context) "
                            "and verify Postgres RLS enforces the same boundary."
                        ),
                        "Every SQL read/update/delete on tenant-owned tables must include `AND tenant_id = <auth_tenant_id>` in its WHERE clause.",
                    )

    return findings
