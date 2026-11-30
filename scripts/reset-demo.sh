#!/usr/bin/env bash
# Reset the netbanking demo data to the baseline used by the agentic scenarios in netbanking_new.
set -euo pipefail

NS="${NB_NAMESPACE:-netbanking-new}"
USERS="${NB_LIMIT_USERS:-anand.awasthi bob alice snehal john}"
CHECKING_C="${NB_CHECKING_CENTS:-250000}"
SAVINGS_C="${NB_SAVINGS_CENTS:-1000000}"
LIMIT_C="${NB_LIMIT_CENTS:-100000}"

echo "=== Resetting Demo Baseline in namespace: $NS ==="

oc -n "$NS" exec -i deploy/netbanking-new -- env USERS="$USERS" CK="$CHECKING_C" SV="$SAVINGS_C" LM="$LIMIT_C" \
  python - <<'PY'
import os, sqlite3

c = sqlite3.connect("/data/netbanking_new.db")
ck, sv, lm = int(os.environ["CK"]), int(os.environ["SV"]), int(os.environ["LM"])
users = os.environ["USERS"].split()

c.execute("DELETE FROM transactions WHERE kind != 'OPENING'")
c.execute("UPDATE accounts SET balance_cents = ? WHERE type = 'CHECKING'", (ck,))
c.execute("UPDATE accounts SET balance_cents = ? WHERE type = 'SAVINGS'", (sv,))
c.execute("""UPDATE transactions SET amount_cents = ?, balance_after_cents = ?
             WHERE kind = 'OPENING' AND account_id IN (SELECT id FROM accounts WHERE type = 'CHECKING')""", (ck, ck))
c.execute("""UPDATE transactions SET amount_cents = ?, balance_after_cents = ?
             WHERE kind = 'OPENING' AND account_id IN (SELECT id FROM accounts WHERE type = 'SAVINGS')""", (sv, sv))
c.execute("UPDATE customers SET daily_limit_cents = NULL")
for u in users:
    c.execute("UPDATE customers SET daily_limit_cents = ? WHERE username = ?", (lm, u))
c.execute("DELETE FROM audit_events WHERE channel = 'agent_governed'")
try:
    c.execute("DELETE FROM approval_requests")
except Exception:
    pass  # table appears once the HITL image has started
c.commit()

print("customers:")
for row in c.execute("SELECT username, daily_limit_cents FROM customers ORDER BY id"):
    print("  ", row)
print("accounts:")
for row in c.execute("""SELECT c.username, a.number, a.type, a.balance_cents/100.0
                        FROM accounts a JOIN customers c ON c.id = a.customer_id ORDER BY a.id"""):
    print("  ", row)
PY
echo "=== Reset complete ==="
