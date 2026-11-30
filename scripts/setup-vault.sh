#!/usr/bin/env bash
# Idempotent Vault Enterprise setup for the governed Northbridge demo (namespace eelab).
# Requires: VAULT_ADDR, VAULT_NAMESPACE, VAULT_TOKEN (admin for the namespace) in the environment.
# Nothing secret is stored here. See current_status.md for the Verify console prerequisites.
set -euo pipefail
cd "$(dirname "$0")/.."

ISSUER="${ISSUER:-https://wweelab.verify.ibm.com/oauth2}"
ASSISTANT_IDENTITY_APP="${ASSISTANT_IDENTITY_APP:-77ffe825-fbc8-4438-8d91-cffab8e00e52}"
OPS_IDENTITY_APP="${OPS_IDENTITY_APP:-787c1da0-74d6-4004-ac6d-3c925bc0a937}"
# username=VerifyUserId (the OBO token `sub`); the username is the Vault entity name used by the policy template
USERS="${USERS:-anand.awasthi=6470002HVA bob=644007AK7C alice=644007AK7D snehal=64300859LH john=644007AKFN}"

# 1. Verify as OAuth resource server (JWT validated against Verify JWKS; actor = act.client_id)
cat > /tmp/verify-oauth.json <<J
{"issuer_id":"${ISSUER}","use_jwks":true,"jwks_uri":"${ISSUER}/jwks","user_claim":"sub","unique_id_claim":"sub",
 "supported_algorithms":["RS256"],"actor_claim":"act.client_id","optional_authorization_details":true}
J
vault write sys/config/oauth-resource-server/verify @/tmp/verify-oauth.json >/dev/null
rm -f /tmp/verify-oauth.json
ACC=$(vault read -field=mount_accessor sys/config/oauth-resource-server/verify)

# 2. Policies: the user's baseline ACL + one OBO ceiling per agent (effective = user policy ∩ agent ceiling)
vault policy write nb-customer-delegated vault/nb-customer-delegated.hcl
vault policy write nb-assistant-ceiling vault/nb-assistant-ceiling.hcl
vault policy write nb-ops-ceiling vault/nb-ops-ceiling.hcl

# 2b. KV v1 mount the policies protect. Ceilings are only enforced on real requests to a mounted engine
# (sys/capabilities-self ignores them), so this mount is what lets the demo show CEILING_POLICY_DENIED.
vault secrets list -format=json | grep -q '"netbanking/"' || vault secrets enable -path=netbanking -version=1 kv >/dev/null
for u in ${USERS}; do
  n="${u%%=*}"
  vault write "netbanking/customers/${n}/accounts" demo=true >/dev/null
  vault write "netbanking/customers/${n}/limit" demo=true >/dev/null
  vault write "netbanking/admin/customers/${n}/limit" demo=true >/dev/null
done

ensure_entity() { # name policies metadata  -> prints entity id
  vault write identity/entity name="$1" ${2:+policies="$2"} metadata=kind="$3" >/dev/null
  vault read -field=id "identity/entity/name/$1"
}
ensure_alias() { # alias-name entity-id
  # external_id + issuer are REQUIRED: Vault matches the JWT (issuer, sub/client_id) on them, not on `name`.
  # An alias created without them looks fine in `read identity/entity` but fails with "alias not found".
  vault write identity/entity-alias name="$1" canonical_id="$2" mount_accessor="$ACC" \
    external_id="$1" issuer="$ISSUER" >/dev/null 2>&1 || true
}

# 3. Agents: entity + alias(external_id = identity app client id) + agent-registry registration with its OBO ceiling.
# Re-registering by entity_id updates in place; do NOT also pass id= (that fails with "agent ... does not exist").
for pair in "northbridge_assistant_new=$ASSISTANT_IDENTITY_APP=nb-assistant-ceiling" "northbridge_ops_agent_new=$OPS_IDENTITY_APP=nb-ops-ceiling"; do
  IFS='=' read -r name app ceiling <<<"$pair"
  id=$(ensure_entity "$name" "" agent)
  ensure_alias "$app" "$id"
  vault write agent-registry/register entity_id="$id" display_name="$name" optional_authorization_details=true \
    ceiling_policies="default,default-ceiling,${ceiling}" >/dev/null
done

# 4. Customers: entity (name = bank username) + alias (external_id = Verify user id) + delegated policy
for pair in $USERS; do
  name="${pair%%=*}"; sub="${pair##*=}"
  id=$(ensure_entity "$name" nb-customer-delegated customer)
  if [[ -n "$sub" && "$sub" != "$name" ]]; then
    ensure_alias "$sub" "$id"
  fi
done
echo "Vault governance configured in namespace ${VAULT_NAMESPACE:-<root>}"
