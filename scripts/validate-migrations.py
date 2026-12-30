#!/usr/bin/env python3
"""Execute the complete forward migration chain against a disposable SQLite database.

This is a local regression fixture only. It never connects to Cloudflare D1.
"""
from pathlib import Path
import sqlite3

ROOT = Path(__file__).resolve().parents[1]
db = sqlite3.connect(":memory:")
db.execute("PRAGMA foreign_keys = ON")


def apply(name: str) -> None:
    sql = (ROOT / "migrations" / name).read_text(encoding="utf-8")
    db.executescript(sql)
    print(f"PASS: migration {name} applies to a clean disposable database")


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


# Exercise the real baseline schema and every additive migration in order.
for number in range(1, 8):
    apply(f"{number:04d}_" + {
        1:"staging_schema.sql",
        2:"catalog_and_welcome_bonus.sql",
        3:"plan_server_binding.sql",
        4:"order_item_quota_snapshot.sql",
        5:"server_protocol_capabilities.sql",
        6:"wallet_ledger.sql",
        7:"wireguard_only.sql",
    }[number])

must_allow(
    "migration 0007 accepts a WireGuard plan",
    """INSERT INTO plans
       (id,title,duration_days,quota_bytes,device_limit,price_minor,currency,is_active,sort_order,created_at,updated_at,protocol,region_code)
       VALUES ('p1','Plan 1',30,1048576,1,1000,'TOMAN',1,1,100,100,'WIREGUARD','GLOBAL')""",
)
must_reject(
    "migration 0007 rejects a non-WireGuard plan at the database layer",
    """INSERT INTO plans
       (id,title,duration_days,quota_bytes,device_limit,price_minor,currency,is_active,sort_order,created_at,updated_at,protocol,region_code)
       VALUES ('p-v2','Legacy plan',30,1048576,1,1000,'TOMAN',1,2,100,100,'V2RAY','GLOBAL')""",
)
must_allow(
    "migration 0007 accepts an unconfigured server with no protocol capability",
    "INSERT INTO vpn_servers(id,label,region,status,capacity_limit,created_at,updated_at,supported_protocols) VALUES ('s-empty','Unconfigured','GLOBAL','unconfigured',0,100,100,'')",
)
must_reject(
    "migration 0007 rejects unsupported server protocol capabilities",
    "INSERT INTO vpn_servers(id,label,region,status,capacity_limit,created_at,updated_at,supported_protocols) VALUES ('s-v2','Legacy','GLOBAL','unconfigured',0,100,100,'V2RAY')",
)

must_allow("baseline schema accepts two isolated customer fixtures",
           "INSERT INTO customers(id,email,created_at,updated_at) VALUES ('c1','c1@example.test',1,1),('c2','c2@example.test',1,1)")

must_allow(
    "migration 0006 accepts a valid TOMAN wallet transaction",
    """INSERT INTO wallet_transactions
       (id,customer_id,amount_minor,currency,transaction_type,status,description,idempotency_key,actor,created_at)
       VALUES ('w1','c1',1000,'TOMAN','credit','posted','fixture','wallet-key-1','OWNER',100)"""
)
must_reject(
    "migration 0006 rejects wallet ledger updates",
    "UPDATE wallet_transactions SET amount_minor=2000 WHERE id='w1'",
)
must_reject(
    "migration 0006 rejects wallet ledger deletes",
    "DELETE FROM wallet_transactions WHERE id='w1'",
)
must_reject(
    "migration 0006 rejects a non-TOMAN wallet currency",
    """INSERT INTO wallet_transactions
       (id,customer_id,amount_minor,currency,transaction_type,status,description,idempotency_key,actor,created_at)
       VALUES ('w-bad','c1',1000,'USD','credit','posted','fixture','wallet-key-bad','OWNER',101)"""
)

# Build linked customer/order fixtures after the complete base schema exists.
must_allow(
    "baseline schema accepts a pending order and its immutable grouped-order snapshot",
    "INSERT INTO orders(id,customer_id,plan_id,amount_minor,currency,created_at,status,paid_at) VALUES ('o1','c1','p1',1000,'TOMAN',100,'pending',NULL)",
)
must_allow(
    "baseline schema accepts a matching customer order group",
    "INSERT INTO customer_order_groups(id,customer_id,total_amount,currency,created_at,status) VALUES ('g1','c1',1000,'TOMAN',100,'pending')",
)
must_allow(
    "baseline schema accepts a grouped-order item with quota snapshot",
    """INSERT INTO customer_order_group_items
       (id,group_id,order_id,plan_id,plan_title,quantity,unit_price,line_total,quota_bytes)
       VALUES ('i1','g1','o1','p1','Plan 1',1,1000,1000,1048576)""",
)

for number, name in [
    (8,"customer_checkout_idempotency.sql"),
    (9,"grouped_order_integrity.sql"),
    (10,"grouped_order_parent_integrity.sql"),
    (11,"grouped_order_snapshot_immutability.sql"),
    (12,"checkout_idempotency_immutability.sql"),
    (13,"order_payment_state_integrity.sql"),
]:
    apply(f"{number:04d}_{name}")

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
must_allow(
    "migration 0013 permits cancelling an unpaid pending order",
    "INSERT INTO orders(id,customer_id,plan_id,amount_minor,currency,created_at,status,paid_at) VALUES ('cancel-fixture-order','c2','p1',1000,'TOMAN',400,'pending',NULL)",
)
must_allow(
    "grouped order can be created for the cancellation fixture",
    "INSERT INTO customer_order_groups(id,customer_id,total_amount,currency,created_at,status) VALUES ('cancel-fixture-group','c2',1000,'TOMAN',400,'pending')",
)
must_allow(
    "cancellation fixture item links to its matching order and group",
    """INSERT INTO customer_order_group_items
       (id,group_id,order_id,plan_id,plan_title,quantity,unit_price,line_total,quota_bytes)
       VALUES ('cancel-fixture-item','cancel-fixture-group','cancel-fixture-order','p1','Plan 1',1,1000,1000,1048576)""",
)
must_allow(
    "migration 0013 permits pending-to-cancelled transition without paid_at",
    "UPDATE orders SET status='cancelled' WHERE id='cancel-fixture-order' AND status='pending' AND paid_at IS NULL",
)
must_allow(
    "cancelled grouped order retains its parent history",
    "UPDATE customer_order_groups SET status='cancelled' WHERE id='cancel-fixture-group' AND status='pending'",
)
must_reject(
    "migration 0013 prevents reactivating a cancelled order",
    "UPDATE orders SET status='pending' WHERE id='cancel-fixture-order'",
)
print("PASS: migrations 0001–0013 execute in order and all database integrity fixtures pass")
