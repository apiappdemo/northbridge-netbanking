#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="${NB_NAMESPACE:-netbanking-new}"
CLIENT_ID="${OIDC_CLIENT_ID:-}"
CLIENT_SECRET="${OIDC_CLIENT_SECRET:-}"

echo "=== Configuring IBM Verify OIDC for Northbridge Netbanking ($NAMESPACE) ==="

if [[ -z "$CLIENT_ID" ]]; then
  read -r -p "Enter Verify OIDC Client ID: " CLIENT_ID
fi

if [[ -z "$CLIENT_SECRET" ]]; then
  read -rs -p "Enter Verify OIDC Client Secret: " CLIENT_SECRET
  echo
fi

SESSION_SECRET="$(openssl rand -base64 48)"

oc -n "$NAMESPACE" create secret generic netbanking-new-oidc \
  --from-literal=OIDC_CLIENT_ID="$CLIENT_ID" \
  --from-literal=OIDC_CLIENT_SECRET="$CLIENT_SECRET" \
  --from-literal=SESSION_SECRET="$SESSION_SECRET" \
  --dry-run=client -o yaml | oc apply -f -

echo "Restarting Deployment netbanking-new..."
oc -n "$NAMESPACE" rollout restart deploy/netbanking-new
oc -n "$NAMESPACE" rollout status deploy/netbanking-new

APP_URL="$(oc -n "$NAMESPACE" get route netbanking-new -o jsonpath='https://{.spec.host}')"
echo "=== Configuration complete ==="
echo "Application URL: $APP_URL"
echo "OIDC Callback:   $APP_URL/auth/callback"
