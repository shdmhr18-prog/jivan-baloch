#!/usr/bin/env python3
"""Execute grouped-order and payment-state migrations against disposable in-memory SQLite fixtures.

This is a local regression test only. It never connects to Cloudflare D1.
"""
from pathlib import Path
import sqlite3

ROOT = Path(__file__).resolve().parents[1]
db = sqlite3.connect(":memory:")
db.execute("PRAGMA foreign_keys = ON")

# Minimal disposable schema matching the columns used by migrations 0008–0013.
db.executescript("""
CREATE TABLE customers (id TEXT PRIMARY KEY);
CREATE TABLE orders (
  id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, plan_id TEXT NOT NULL,
  amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, created_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', paid_at INTEGER
);
CREATE TABLE customer_order_groups (
  id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, total_amount INTEGER NOT NULL,
  currency TEXT NOT NULL, created_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending'
);
CREATE TABLE customer_order_group_items (
  id TEXT PRIMARY KEY, group_id TEXT NOT NULL, order_id TEXT NOT NULL,
  plan_id TEXT NOT NULL, plan_title TEXT NOT NULL, quantity INTEGER NOT NULL,
  unit_price INTEGER NOT NULL, line_total INTEGER NOT NULL, quota_bytes INTEGER
);
INSERT INTO customers(id) VALUES ('c1'), ('c2');
INSERT INTO orders(id,customer_id,plan_id,amount_minor,currency,created_at)
VALUES ('o1','c1','p1',1000,'TOMAN',100);
INSERT INTO customer_order_groups(id,customer_id,total_amount,currency,created_at)
VALUES ('g1','c1',1000,'TOMAN',100);
INSERT INTO customer_order_group_items
(id,group_id,order_id,plan_id,plan_title,quantity,unit_price,line_total,quota_bytes)
VALUES ('i1','g1','o1','p1','Plan 1',1,1000,1000,1048576);
""")

def apply(name: str) -> None:
    sql = (ROOT / "migrations" / name).read_text(encoding="utf-8")
    db.executescript(sql)

def must_reject(label: str, sql: str, params=()) -> None:
    try:
        db.execute(sql, params)
    except sqlite3.IntegrityError:
        db.rollback()
        print(f"PASS: {label}")
        return
    raise AssertionError(f"Expected SQLite integrity rejection: {label}")

def must_allow(label: str, sql: str, params=()) -> None:
    try:
        db.execute(sql, params)
        db.commit()
    except sqlite3.IntegrityError as exc:
        raise AssertionError(f"Unexpected SQLite rejection: {label}: {exc}") from exc
    print(f"PASS: {label}")

apply("0008_customer_checkout_idempotency.sql")
must_allow(
    "migration 0008 accepts a valid customer/group idempotency record",
    "INSERT INTO customer_checkout_idempotency VALUES (?,?,?,?,?,?)",
    ("x1","c1","key-1","g1",'{"success":true}',101),
)
must_reject(
    "migration 0008 unique customer/idempotency key rejects duplicates",
    "INSERT INTO customer_checkout_idempotency VALUES (?,?,?,?,?,?)",
    ("x2","c1","key-1","g1",'{"success":true}',102),
)

apply("0009_grouped_order_integrity.sql")
must_reject(
    "migration 0009 rejects a group item whose plan differs from its order",
    "INSERT INTO customer_order_group_items VALUES (?,?,?,?,?,?,?,?,?)",
    ("i-bad-plan","g1","o1","other","Plan",1,1000,1000,1048576),
)
must_reject(
    "migration 0009 rejects a group item whose group belongs to another customer",
    "INSERT INTO customer_order_group_items VALUES (?,?,?,?,?,?,?,?,?)",
    ("i-bad-customer","g2","o1","p1","Plan",1,1000,1000,1048576),
)
must_reject(
    "migration 0009 rejects an idempotency record linked to another customer",
    "INSERT INTO customer_checkout_idempotency VALUES (?,?,?,?,?,?)",
    ("x-bad","c2","key-2","g1",'{"success":true}',103),
)
must_reject(
    "migration 0009 rejects rebinding an idempotency record to another customer's group",
    "UPDATE customer_checkout_idempotency SET customer_id='c2' WHERE id='x1'",
)

apply("0010_grouped_order_parent_integrity.sql")
must_reject(
    "migration 0010 blocks changing a group customer when children exist",
    "UPDATE customer_order_groups SET customer_id='c2' WHERE id='g1'",
)
must_reject(
    "migration 0010 blocks changing an order customer while it is grouped",
    "UPDATE orders SET customer_id='c2' WHERE id='o1'",
)
must_reject(
    "migration 0010 blocks changing an order plan while it is grouped",
    "UPDATE orders SET plan_id='p2' WHERE id='o1'",
)
must_reject("migration 0010 blocks deleting a referenced order group",
             "DELETE FROM customer_order_groups WHERE id='g1'")
must_reject("migration 0010 blocks deleting a referenced order",
             "DELETE FROM orders WHERE id='o1'")
must_reject("migration 0010 blocks deleting a customer with grouped history",
             "DELETE FROM customers WHERE id='c1'")

apply("0011_grouped_order_snapshot_immutability.sql")
must_reject(
    "migration 0011 blocks any edit to a grouped-order line snapshot",
    "UPDATE customer_order_group_items SET quantity=2 WHERE id='i1'",
)
must_reject(
    "migration 0011 blocks deleting a grouped-order line snapshot",
    "DELETE FROM customer_order_group_items WHERE id='i1'",
)
must_reject(
    "migration 0011 blocks edits to order financial identity and amount",
    "UPDATE orders SET amount_minor=2000 WHERE id='o1'",
)
must_reject(
    "migration 0011 blocks edits to group financial snapshot fields",
    "UPDATE customer_order_groups SET total_amount=2000 WHERE id='g1'",
)
must_allow(
    "migration 0011 keeps order lifecycle status and paid_at mutable",
    "UPDATE orders SET status='paid', paid_at=200 WHERE id='o1'",
)
must_allow(
    "migration 0011 keeps order-group lifecycle status mutable",
    "UPDATE customer_order_groups SET status='completed' WHERE id='g1'",
)

apply("0012_checkout_idempotency_immutability.sql")
must_reject(
    "migration 0012 blocks editing the stored checkout replay response",
    "UPDATE customer_checkout_idempotency SET response_json='{}' WHERE id='x1'",
)
must_reject(
    "migration 0012 blocks deleting a checkout idempotency replay record",
    "DELETE FROM customer_checkout_idempotency WHERE id='x1'",
)
must_allow(
    "migration 0012 still permits inserting a new checkout idempotency replay record",
    "INSERT INTO customer_checkout_idempotency VALUES (?,?,?,?,?,?)",
    ("x3","c1","key-3","g1",'{"success":true}',104),
)

apply("0013_order_payment_state_integrity.sql")
must_reject(
    "migration 0013 rejects a paid order without paid_at",
    "UPDATE orders SET paid_at=NULL WHERE id='o1'",
)
must_reject(
    "migration 0013 rejects a pending order with paid_at",
    "UPDATE orders SET status='pending', paid_at=200 WHERE id='o1'",
)
must_reject(
    "migration 0013 rejects an illegal paid-to-cancelled transition",
    "UPDATE orders SET status='cancelled' WHERE id='o1'",
)
must_reject(
    "migration 0013 rejects changing an immutable settlement timestamp",
    "UPDATE orders SET paid_at=201 WHERE id='o1'",
)
must_allow(
    "migration 0013 permits the legal paid-to-refunded transition without rewriting paid_at",
    "UPDATE orders SET status='refunded' WHERE id='o1'",
)
must_reject(
    "migration 0013 rejects transitions out of refunded state",
    "UPDATE orders SET status='paid' WHERE id='o1'",
)
must_reject(
    "migration 0013 rejects inserting a paid order without paid_at",
    "INSERT INTO orders(id,customer_id,plan_id,amount_minor,currency,created_at,status,paid_at) VALUES ('o-bad-paid','c1','p1',1000,'TOMAN',300,'paid',NULL)",
)
must_reject(
    "migration 0013 rejects inserting a pending order with paid_at",
    "INSERT INTO orders(id,customer_id,plan_id,amount_minor,currency,created_at,status,paid_at) VALUES ('o-bad-pending','c1','p1',1000,'TOMAN',300,'pending',300)",
)
must_allow(
    "migration 0013 permits a valid pending order without paid_at",
    "INSERT INTO orders(id,customer_id,plan_id,amount_minor,currency,created_at,status,paid_at) VALUES ('o-valid-pending','c1','p1',1000,'TOMAN',300,'pending',NULL)",
)
print("PASS: migrations 0008–0013 executed successfully against disposable in-memory SQLite fixtures")
