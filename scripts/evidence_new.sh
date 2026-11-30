#!/usr/bin/env bash
# Print the audit evidence for Governed Agent actions in netbanking_new.
# Read-only. Needs `oc` logged in.
set -euo pipefail

NS="${NB_NAMESPACE:-netbanking-new}"

oc -n "$NS" exec -i deploy/netbanking-new -- python - <<'PY'
import sqlite3

c = sqlite3.connect("/data/netbanking_new.db")
print("=== Governed Audit Events (Oldest First) ===")
print(f"{'id':>3}  {'time (UTC)':19}  {'actor':26} {'delegated':14} {'status':24} {'action':20} detail")
print("-" * 120)
q = """SELECT e.id, substr(e.created_at,1,19), e.actor, COALESCE(e.delegated_user,'-'), COALESCE(e.governance_status,'ALLOWED'), e.action, e.detail
       FROM audit_events e ORDER BY e.id"""
for i, t, a, d_u, st, ac, d in c.execute(q):
    print(f"{i:>3}  {t:19}  {a:26} {d_u:14} {st:24} {ac:20} {d}")

print("\n=== Balances & Limits ===")
for u, lim in c.execute("SELECT username, daily_limit_cents/100.0 FROM customers ORDER BY id"):
    print(f"  {u}: daily limit override = {lim}")
for u, n, t, b in c.execute("""SELECT c.username, a.number, a.type, a.balance_cents/100.0
                               FROM accounts a JOIN customers c ON c.id = a.customer_id ORDER BY a.id"""):
    print(f"  {u:14} {n} {t:9} {b:>10.2f}")
PY
