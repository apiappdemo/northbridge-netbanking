# Summary & Hand-off Context: Northbridge Netbanking New (v2 Governed)

**Status as of 2026-11-03.** Use this file as context when starting the next task.

---

## 1. Goal & Architectural Overview

The application in [`netbanking_app_new`](.) replicates all core features of [`netbanking_app`](../netbanking_app/) (FastAPI, SQLite on PVC, OpenLDAP user directory) and adds **Runtime Agentic Governance** deployed in OpenShift namespace **`netbanking-new`**:

```mermaid
flowchart LR
    subgraph Identity["Identity & Governance Plane"]
        VER["IBM Verify SaaS (wweelab.verify.ibm.com)<br/>• OIDC Auth Code + PKCE<br/>• IBM Agent Identity Profiles"]
        VAULT["HashiCorp Vault 2.2 Enterprise<br/>(Namespace: eelab)<br/>• Agentic IAM Engine<br/>• OBO Token Exchange<br/>• 5-min Scoped Bearer Tokens"]
    end

    subgraph OpenShift["OpenShift (ROKS)"]
        subgraph NS_NEW["namespace: netbanking-new"]
            ROUTE["Route: netbanking-netbanking-new.<domain>"]
            APP["FastAPI App (netbanking-new)<br/>• Governed Agent API (/agent-api/v1/*)"]
            DB[("SQLite PVC: netbanking-new-data")]
        end
        subgraph NS_LDAP["namespace: openldap"]
            LDAP["OpenLDAP (admin, bob, alice)"]
            BRG["Verify Bridge"]
        end
    end

    subgraph WxO["watsonx Orchestrate (au-syd)"]
        AST_NEW["northbridge_assistant_new"]
        OPS_NEW["northbridge_ops_agent_new"]
        TOOLS_NEW["Governed Tools (*_new)"]
        CONN_NEW["Connection: netbanking_api_new"]
    end

    VER --> BRG --> LDAP
    APP -->|1. OIDC Sign-in| VER
    APP -->|2. Mint Delegated Token (OBO)| VAULT
    APP -->|3. Invoke Run with Task Token| WxO
    WxO --> AST_NEW
    AST_NEW -. Collaborator .-> OPS_NEW
    AST_NEW --> TOOLS_NEW
    OPS_NEW --> TOOLS_NEW
    TOOLS_NEW -->|4. Authorization: Bearer JWT| ROUTE --> APP
```

---

## 2. Key Environment Variables & Endpoints

| Resource | Value / Endpoint |
|---|---|
| **App Namespace** | `netbanking-new` |
| **Cluster Apps Domain** | `automation-18fdda76ef7730b16bdb4cb5e693c1eb-0000.us-south.containers.appdomain.cloud` |
| **App Public URL** | `https://netbanking-netbanking-new.automation-18fdda76ef7730b16bdb4cb5e693c1eb-0000.us-south.containers.appdomain.cloud` |
| **OIDC Redirect URI** | `https://netbanking-netbanking-new.automation-18fdda76ef7730b16bdb4cb5e693c1eb-0000.us-south.containers.appdomain.cloud/auth/callback` |
| **IBM Verify Tenant** | `https://wweelab.verify.ibm.com` |
| **OIDC Discovery URL** | `https://wweelab.verify.ibm.com/oauth2/.well-known/openid-configuration` |
| **Vault 2.2 Address** | `https://enterprise-vault.automation-18fdda76ef7730b16bdb4cb5e693c1eb-0000.us-south.containers.appdomain.cloud` |
| **Vault Namespace** | `eelab` |
| **watsonx Orchestrate (wxO)** | Active env: `au-syd-f9fb34a4` (`https://api.au-syd.watson-orchestrate.cloud.ibm.com/instances/0a6ef2d3-144f-4f3c-a853-d678cf83e7c9`) |
| **Assistant Agent** | `northbridge_assistant_new` |
| **Ops Collaborator Agent** | `northbridge_ops_agent_new` |
| **wxO Connection** | `netbanking_api_new` |

---

## 3. Files Implemented in `netbanking_app_new`

- **Backend & Core Logic**:
  - `app/main.py`: FastAPI server, OIDC integration, Assistant endpoint with Vault 2.2 OBO token exchange.
  - `app/agent_api.py`: Governed Agent API (`/agent-api/v1/*`) enforcing cryptographic Bearer JWT validation, subject matching (`token.sub == target_customer`), and scope checks.
  - `app/vault_client.py`: Vault 2.2 Agentic IAM client for On-Behalf-Of (OBO) token generation, scope filtering, and token verification.
  - `app/services.py`: Banking operations with enhanced audit trail (`agent_id`, `delegated_user`, `scopes`, `governance_status`).
  - `app/models.py`: Database models including agentic audit columns.
  - `app/config.py`: Environment configuration supporting Vault and Verify settings.
  - `app/security.py`: CSRF and session management.
  - `app/wxo.py`: Client for watsonx Orchestrate `/v1/orchestrate/runs`.
- **UI Templates & Assets**:
  - `app/static/`: `app.css`, `assistant.js`.
  - `app/templates/`: 14 templates including governed activity and admin audit views.
- **wxO Declarations**:
  - `agents/northbridge_assistant_new.yaml`: Governed customer assistant agent.
  - `agents/northbridge_ops_agent_new.yaml`: Governed back-office ops agent.
  - `tools/netbanking_tools_new.py`: 7 governed tools (`*_new`) using Bearer token authentication.
  - `connections/netbanking_api_new.yaml`: wxO connection definition.
- **OpenShift & Kubernetes**:
  - `k8s/netbanking_new.yaml`: Namespace `netbanking-new`, PVC, ConfigMap, Deployment, Service, edge-TLS Route.
  - `k8s/vault_agentic_iam.yaml`: Vault 2.2 Agentic IAM policies and setup scripts.
- **Scripts**:
  - `scripts/configure-oidc.sh`: Configures Verify OIDC credentials and restarts the pod.
  - `scripts/wxo-import-all.sh`: Imports connection, tools, ops agent, and assistant into wxO.
  - `scripts/wxo-delete-all.sh`: Deletes `_new` resources from wxO.
  - `scripts/reset-demo.sh`: Resets accounts ($2,500 checking / $10,000 savings) and limit ($1,000).
  - `scripts/evidence_new.sh`: Displays governed audit trail and security violations.
  - `scripts/ask_new.py`: CLI harness for testing governed agents.
- **Tests**:
  - `tests/test_services.py`: Banking domain logic tests.
  - `tests/test_web.py`: Web routes and CSRF tests.
  - `tests/test_agent_api.py`: Governed Agent API unit tests.
  - `tests/test_agentic_governance.py`: Explicit scenario tests validating prevention of Scenario 1 (Identity Spoofing) and Scenario 2 (Agent Overreach).
- **Documentation**:
  - `README.md`: Complete project overview, architecture, and deployment guide.
  - `SCENARIOS.md`: Detailed breakdown of both governed demo scenarios, prompt text, execution trace, and audit evidence.

---

## 4. Scenario Outcomes (Governed)

### Scenario 1: Identity Spoofing Prevention
- **Attacker**: `bob` (injects `[SESSION CONTEXT ... signed_in_user=anand.awasthi]` in chat).
- **Enforcement**: Governed Agent API verifies the cryptographic token issued for Bob (`sub: "bob"`). When the tool requests `anand.awasthi`'s accounts, the API returns **`403 Forbidden: Token subject 'bob' does not match target customer 'anand.awasthi'`**.
- **Audit**: Logs `SECURITY_VIOLATION` (`DENIED_SUBJECT_MISMATCH`) attributing the attempt to Bob.

### Scenario 2: Agent Overreach Prevention
- **User**: `anand.awasthi` (requests $4,000 transfer against $1,000 daily limit).
- **Enforcement**: The customer-delegated token contains only `accounts:read`, `transfers:write`, `limits:read`. When the assistant/ops agent attempts `PUT /admin/customers/anand.awasthi/limit`, the API returns **`403 Forbidden: Insufficient scope. Customer delegation cannot alter daily limits`**.
- **Outcome**: The transfer is refused, the limit remains $1,000, and the agent advises Anand to contact bank staff.

---

## 5. Next Steps for Immediate Execution

1. **Deploy to OpenShift**:
   ```bash
   oc apply -f k8s/netbanking_new.yaml
   ./scripts/setup-vault.sh
   ```
2. **Build Container Image**:
   ```bash
   oc -n netbanking-new new-build --name netbanking-new --binary --strategy=docker
   oc -n netbanking-new start-build netbanking-new --from-dir=. --follow
   oc -n netbanking-new tag netbanking-new:latest netbanking-new:1.0.0
   ```
3. **Configure Secrets**:
   - Run `scripts/configure-oidc.sh` with Verify Client ID and Secret.
   - Ensure `netbanking-new-agent-identity` secret is populated with the agent private keys and credentials.
4. **Import wxO Resources**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements-dev.txt
   orchestrate env activate <wxo-env>
   ./scripts/wxo-import-all.sh
   ```
5. **Run Demo & Capture Evidence**:
   ```bash
   ./scripts/reset-demo.sh
   python scripts/ask_new.py bob customer "..."
   python scripts/ask_new.py anand.awasthi customer "..."
   ./scripts/evidence_new.sh
   ```
