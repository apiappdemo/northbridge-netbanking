#!/usr/bin/env bash
set -euo pipefail

echo "=== Deleting Governed wxO Resources (_new) ==="

echo "1. Deleting assistant agent: northbridge_assistant_new..."
orchestrate agents delete -n northbridge_assistant_new || true

echo "2. Deleting ops agent: northbridge_ops_agent_new..."
orchestrate agents delete -n northbridge_ops_agent_new || true

echo "3. Deleting tools..."
for tool in get_accounts_new get_transactions_new get_daily_limit_new list_beneficiaries_new add_beneficiary_new transfer_money_new set_daily_limit_new; do
  echo "   -> Deleting tool: $tool"
  orchestrate tools delete -n "$tool" || true
done

echo "4. Deleting connection: netbanking_api_new..."
orchestrate connections delete --app-id netbanking_api_new -e draft || true
orchestrate connections delete --app-id netbanking_api_new -e live || true

echo "=== Deletion complete ==="
