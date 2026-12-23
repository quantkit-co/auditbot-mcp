"""Deterministic repro simulations for money rounding, race conditions, and webhook replay."""

from dataclasses import asdict, dataclass
from typing import Dict, List


@dataclass
class LineItemSpec:
    sku: str
    qty: int
    unit_price_cents: int


def simulate_penny_drift(
    items: List[LineItemSpec] | None = None,
    tax_bps: int = 825,
) -> Dict[str, object]:
    """Compare naive per-line float tax rounding against integer-cent order-level tax.

    tax_bps = 825 represents 8.25% sales tax.
    """
    if items is None:
        items = [
            LineItemSpec("LATTE-12", 2, 475),   # $4.75 x 2 = $9.50
            LineItemSpec("PASTRY-03", 3, 349),  # $3.49 x 3 = $10.47
            LineItemSpec("BEANS-1LB", 1, 1699), # $16.99 x 1 = $16.99
        ]

    # Broken path: float multiplication + per-line rounding + float sum
    tax_rate = tax_bps / 10000.0
    broken_lines = []
    broken_subtotal_float = 0.0
    broken_tax_sum_float = 0.0
    for it in items:
        unit_dollars = it.unit_price_cents / 100.0
        line_sub = round(unit_dollars * it.qty, 2)
        line_tax = round(line_sub * tax_rate, 2)
        broken_subtotal_float += line_sub
        broken_tax_sum_float += line_tax
        broken_lines.append({
            "sku": it.sku,
            "qty": it.qty,
            "unit_cents": it.unit_price_cents,
            "line_subtotal_cents": round(line_sub * 100),
            "per_line_tax_cents": round(line_tax * 100),
        })
    broken_total_cents = round((broken_subtotal_float + broken_tax_sum_float) * 100)
    broken_tax_cents = round(broken_tax_sum_float * 100)

    # Safe path: pure integer-cent arithmetic with half-up rounding at order level
    safe_subtotal_cents = sum(it.unit_price_cents * it.qty for it in items)
    safe_tax_cents = (safe_subtotal_cents * tax_bps + 5000) // 10000
    safe_total_cents = safe_subtotal_cents + safe_tax_cents

    drift_cents = broken_total_cents - safe_total_cents

    return {
        "tax_bps": tax_bps,
        "tax_pct": f"{tax_bps / 100:.2f}%",
        "items": broken_lines,
        "broken_subtotal_cents": round(broken_subtotal_float * 100),
        "broken_tax_cents": broken_tax_cents,
        "broken_total_cents": broken_total_cents,
        "safe_subtotal_cents": safe_subtotal_cents,
        "safe_tax_cents": safe_tax_cents,
        "safe_total_cents": safe_total_cents,
        "drift_cents": drift_cents,
    }


def simulate_race_and_replay() -> Dict[str, object]:
    """Deterministic simulation of double-sell inventory race and Stripe webhook replay."""
    # 1. Inventory race: initial stock = 1, two concurrent checkout requests for qty = 1
    initial_stock = 1
    # Broken read-modify-write: both read stock=1 before either writes
    broken_reads = [initial_stock, initial_stock]
    broken_allowed = sum(1 for s in broken_reads if s >= 1)
    broken_final_stock = initial_stock - broken_allowed  # -1 oversell

    # Safe atomic conditional UPDATE ... WHERE stock >= 1
    safe_stock = initial_stock
    safe_allowed = 0
    safe_rejected = 0
    for _ in range(2):
        if safe_stock >= 1:
            safe_stock -= 1
            safe_allowed += 1
        else:
            safe_rejected += 1

    # 2. Webhook replay: same Stripe event evt_syn_checkout_001 ($125.00 = 12500 cents) delivered twice
    event_id = "evt_syn_checkout_001"
    credit_cents = 12500
    broken_wallet_cents = 0
    for _ in range(2):
        broken_wallet_cents += credit_cents  # no dedupe store

    seen_events = set()
    safe_wallet_cents = 0
    safe_deduped = 0
    for _ in range(2):
        if event_id in seen_events:
            safe_deduped += 1
            continue
        seen_events.add(event_id)
        safe_wallet_cents += credit_cents

    return {
        "inventory_race": {
            "initial_stock": initial_stock,
            "concurrent_requests": 2,
            "broken_orders_accepted": broken_allowed,
            "broken_final_stock": broken_final_stock,
            "safe_orders_accepted": safe_allowed,
            "safe_orders_rejected": safe_rejected,
            "safe_final_stock": safe_stock,
        },
        "webhook_replay": {
            "event_id": event_id,
            "deliveries": 2,
            "event_amount_cents": credit_cents,
            "broken_wallet_cents": broken_wallet_cents,
            "broken_overcredit_cents": broken_wallet_cents - credit_cents,
            "safe_wallet_cents": safe_wallet_cents,
            "safe_duplicates_blocked": safe_deduped,
        },
    }
