from __future__ import annotations

import os
import secrets
from dataclasses import dataclass

DEFAULT_DISCOVERY_URL = (
    "https://wweelab.verify.ibm.com/oauth2/.well-known/openid-configuration"
)
DEFAULT_PUBLIC_URL = (
    "https://netbanking-netbanking-new.automation-18fdda76ef7730b16bdb4cb5e693c1eb-0000.us-south.containers.appdomain.cloud"
)
_PLACEHOLDERS = {"", "changeme", "placeholder", "pending"}


def _csv(value: str) -> frozenset[str]:
    return frozenset(v.strip().lower() for v in value.split(",") if v.strip())


@dataclass(frozen=True)
class Settings:
    public_base_url: str = DEFAULT_PUBLIC_URL
    oidc_discovery_url: str = DEFAULT_DISCOVERY_URL
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid profile email"
    verify_logout_url: str = ""
    session_secret: str = ""
    session_max_age: int = 3600
    database_url: str = "sqlite:////data/netbanking_new.db"
    admin_users: frozenset[str] = frozenset({"admin"})
    daily_limit_cents: int = 1_000_000  # $10,000.00 default daily limit
    currency: str = "USD"
    bank_name: str = "Northbridge Bank (Governed)"

    # Human-in-the-loop (HITL): agent transfers ABOVE this amount need the customer's approval (0 = disabled)
    hitl_threshold_cents: int = 10_000  # $100.00
    hitl_wait_seconds: float = 25.0  # how long the agent's API call waits (keep below the ~30s route/tool timeouts)
    hitl_ttl_seconds: int = 300  # a pending/approved request is valid for this long

    # IBM Agent Identity & Vault 2.2 Agentic IAM Governance
    agentic_governance_enabled: bool = True
    jwt_secret: str = ""  # Symmetric secret for dev/testing or shared signing
    jwt_public_key: str = ""  # Public key (PEM) for verifying RS256 tokens from Vault / Verify
    jwt_issuer: str = "https://wweelab.verify.ibm.com/oauth2"
    jwt_audience: str = "netbanking_app_new"
    vault_addr: str = "https://enterprise-vault.automation-18fdda76ef7730b16bdb4cb5e693c1eb-0000.us-south.containers.appdomain.cloud"
    vault_namespace: str = "eelab"
    vault_role: str = "customer-delegated-agent"
    assistant_agent_id: str = "northbridge_assistant_new"
    ops_agent_id: str = "northbridge_ops_agent_new"
    # IBM Verify (Agent Identity) token endpoint and agent credentials (private_key_jwt)
    verify_token_url: str = "https://wweelab.verify.ibm.com/oauth2/token"
    assistant_client_id: str = ""  # OBO application
    assistant_identity_client_id: str = ""  # agent identity application (actor)
    assistant_kid: str = ""
    assistant_private_key: str = ""
    ops_client_id: str = ""
    ops_identity_client_id: str = ""
    ops_kid: str = ""
    ops_private_key: str = ""

    # watsonx Orchestrate runtime settings
    wxo_url: str = ""  # https://api.<region>.watson-orchestrate.cloud.ibm.com/instances/<id>
    wxo_api_key: str = ""  # IBM Cloud API key
    wxo_agent_id: str = ""  # Assistant agent ID
    wxo_iam_url: str = "https://iam.cloud.ibm.com/identity/token"

    @property
    def wxo_configured(self) -> bool:
        return bool(self.wxo_url and self.wxo_api_key and self.wxo_agent_id)

    @property
    def cookie_secure(self) -> bool:
        return self.public_base_url.startswith("https://")

    @property
    def redirect_uri(self) -> str:
        return f"{self.public_base_url.rstrip('/')}/auth/callback"

    @property
    def oidc_configured(self) -> bool:
        return (
            self.oidc_client_id.strip().lower() not in _PLACEHOLDERS
            and self.oidc_client_secret.strip().lower() not in _PLACEHOLDERS
        )

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        return cls(
            public_base_url=env.get("PUBLIC_BASE_URL", cls.public_base_url).rstrip("/"),
            oidc_discovery_url=env.get("OIDC_DISCOVERY_URL", DEFAULT_DISCOVERY_URL),
            oidc_client_id=env.get("OIDC_CLIENT_ID", ""),
            oidc_client_secret=env.get("OIDC_CLIENT_SECRET", ""),
            oidc_scopes=env.get("OIDC_SCOPES", cls.oidc_scopes),
            verify_logout_url=env.get("VERIFY_LOGOUT_URL", ""),
            session_secret=env.get("SESSION_SECRET") or secrets.token_urlsafe(48),
            session_max_age=int(env.get("SESSION_MAX_AGE", cls.session_max_age)),
            database_url=env.get("DATABASE_URL", cls.database_url),
            admin_users=_csv(env.get("ADMIN_USERS", "admin")),
            daily_limit_cents=int(env.get("DAILY_LIMIT_CENTS", cls.daily_limit_cents)),
            currency=env.get("CURRENCY", cls.currency),
            bank_name=env.get("BANK_NAME", cls.bank_name),
            hitl_threshold_cents=int(env.get("HITL_THRESHOLD_CENTS", cls.hitl_threshold_cents)),
            hitl_wait_seconds=float(env.get("HITL_WAIT_SECONDS", cls.hitl_wait_seconds)),
            hitl_ttl_seconds=int(env.get("HITL_TTL_SECONDS", cls.hitl_ttl_seconds)),
            agentic_governance_enabled=env.get("AGENTIC_GOVERNANCE_ENABLED", "true").lower() in ("1", "true", "yes"),
            jwt_secret=env.get("JWT_SECRET", env.get("SESSION_SECRET", "northbridge-agentic-governance-secret")),
            jwt_public_key=env.get("JWT_PUBLIC_KEY", ""),
            jwt_issuer=env.get("JWT_ISSUER", cls.jwt_issuer),
            jwt_audience=env.get("JWT_AUDIENCE", cls.jwt_audience),
            vault_addr=env.get("VAULT_ADDR", cls.vault_addr),
            vault_namespace=env.get("VAULT_NAMESPACE", "eelab"),
            vault_role=env.get("VAULT_ROLE", cls.vault_role),
            assistant_agent_id=env.get("ASSISTANT_AGENT_NAME", cls.assistant_agent_id),
            ops_agent_id=env.get("OPS_AGENT_NAME", cls.ops_agent_id),
            verify_token_url=env.get("VERIFY_TOKEN_URL", cls.verify_token_url),
            assistant_client_id=env.get("ASSISTANT_CLIENT_ID", ""),
            assistant_identity_client_id=env.get("ASSISTANT_IDENTITY_CLIENT_ID", ""),
            assistant_kid=env.get("ASSISTANT_KID", ""),
            assistant_private_key=env.get("ASSISTANT_PRIVATE_KEY", ""),
            ops_client_id=env.get("OPS_CLIENT_ID", ""),
            ops_identity_client_id=env.get("OPS_IDENTITY_CLIENT_ID", ""),
            ops_kid=env.get("OPS_KID", ""),
            ops_private_key=env.get("OPS_PRIVATE_KEY", ""),
            wxo_url=env.get("WXO_URL", "").rstrip("/"),
            wxo_api_key=env.get("WXO_API_KEY", ""),
            wxo_agent_id=env.get("WXO_AGENT_ID", ""),
            wxo_iam_url=env.get("WXO_IAM_URL", cls.wxo_iam_url),
        )
