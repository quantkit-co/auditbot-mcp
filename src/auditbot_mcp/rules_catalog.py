"""Static descriptions of the 12 deterministic rules in `checks/rules.py`.

`tests/test_sync.py` fails if an ID, category or severity here stops matching
the vendored rules.
"""

CHECKLIST_URL = "https://github.com/quantkit-co/ai-app-money-concurrency-checklist"

# (rule_id, category, severity, description)
_RULES = [
    ("LOCK-SQL-001", "db_locking", "HIGH",
     "Idempotency key, payment intent ID, checkout session ID or event ID column with no UNIQUE constraint."),
    ("LOCK-APP-001", "db_locking", "CRITICAL",
     "Stock, balance, quantity, seats or credits read and then updated without FOR UPDATE or a guarded UPDATE."),
    ("HOOK-APP-001", "webhook_idempotency", "CRITICAL",
     "Stripe webhook handler that does not verify the signature with constructEvent / construct_event."),
    ("HOOK-APP-002", "webhook_idempotency", "CRITICAL",
     "Webhook handler with no event.id deduplication, so a retried event runs twice."),
    ("HOOK-APP-003", "webhook_idempotency", "HIGH",
     "Outbound Stripe payment, refund, charge, transfer or checkout create call without an idempotency key."),
    ("HOOK-APP-004", "webhook_idempotency", "HIGH",
     "Email, HTTP call or other external side effect inside a DB transaction before COMMIT."),
    ("MONEY-SQL-001", "money_rounding", "CRITICAL",
     "Money, price, tax or fee column stored as FLOAT, DOUBLE or REAL."),
    ("MONEY-APP-001", "money_rounding", "HIGH",
     "Floating-point arithmetic on money or tax values in application code."),
    ("MONEY-APP-002", "money_rounding", "MEDIUM",
     "Tax rounded per line item inside a loop, which drifts from the order total."),
    ("AUTH-SQL-001", "auth_rbac_tenant", "HIGH",
     "Tenant or transactional table without Row Level Security and a policy."),
    ("AUTH-APP-001", "auth_rbac_tenant", "CRITICAL",
     "Price, amount, discount, role or tenant_id trusted from the client request body."),
    ("AUTH-APP-002", "auth_rbac_tenant", "CRITICAL",
     "Query or update by record ID with no tenant or owner filter (IDOR)."),
]


def rules(category_labels: dict[str, str]) -> list[dict[str, str]]:
    return [
        {
            "rule_id": rule_id,
            "category": category,
            "category_label": category_labels[category],
            "severity": severity,
            "description": description,
        }
        for rule_id, category, severity, description in _RULES
    ]
