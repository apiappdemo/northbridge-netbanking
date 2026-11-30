#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "=== Importing Governed wxO Resources (_new) ==="

AGENT_TOKEN="${NETBANKING_AGENT_TOKEN:-${NETBANKING_AGENT_KEY:-}}"
if [[ -z "$AGENT_TOKEN" ]]; then
  echo "Generating dynamic agent key/token for connection..."
  AGENT_TOKEN="$(openssl rand -hex 24)"
fi

cd "$ROOT_DIR"

echo "1. Importing connection: netbanking_api_new..."
orchestrate connections import -f connections/netbanking_api_new.yaml -e draft --app-id netbanking_api_new --api-key "$AGENT_TOKEN"
orchestrate connections import -f connections/netbanking_api_new.yaml -e live --app-id netbanking_api_new --api-key "$AGENT_TOKEN"

echo "2. Importing tools: tools/netbanking_tools_new.py..."
orchestrate tools import -k python -f tools/netbanking_tools_new.py -r tools/requirements.txt --app-id netbanking_api_new

echo "3. Importing ops agent: northbridge_ops_agent_new..."
orchestrate agents import -f agents/northbridge_ops_agent_new.yaml

echo "4. Importing assistant agent: northbridge_assistant_new..."
orchestrate agents import -f agents/northbridge_assistant_new.yaml

echo "=== All _new resources imported successfully ==="
orchestrate agents list
