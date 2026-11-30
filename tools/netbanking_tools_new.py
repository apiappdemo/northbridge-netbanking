"""Northbridge netbanking tools for watsonx Orchestrate (Governed Edition).

v2 (GOVERNED) - Integrates with IBM Agent Identity and Vault 2.2 Agentic IAM:
  * Connection `netbanking_api_new` supplies only the API base URL (its key is NOT used for auth).
  * Authenticates with the per-user, short-lived task token the web app passes in the run
    context (`agent_task_token`). If the token is missing the call fails closed (no fallback key).
  * Every call is validated at the API boundary for subject matching and scope authorization.
"""
from __future__ import annotations

import requests
from ibm_watsonx_orchestrate.run import connections
from ibm_watsonx_orchestrate.run.context import AgentRun

try:
    from ibm_watsonx_orchestrate.agent_builder.connections import ConnectionType, ExpectedCredentials
    from ibm_watsonx_orchestrate.agent_builder.tools import ToolPermission, tool
except ModuleNotFoundError:
    def tool(*_a, **_k):
        return lambda fn: fn

    class ToolPermission:  # type: ignore
        READ_ONLY = READ_WRITE = ADMIN = None

    ConnectionType = ExpectedCredentials = None  # type: ignore

APP_ID = "netbanking_api_new"
CREDS = [ExpectedCredentials(app_id=APP_ID, type=ConnectionType.API_KEY_AUTH)] if ExpectedCredentials else []


def _call(context: AgentRun, method: str, path: str, body: dict | None = None) -> dict:
    token = str((context.request_context or {}).get("agent_task_token") or "").strip()
    if not token:
        return {"error": True, "status": 401, "detail": "No delegated task token in run context; refusing to call the bank API."}
    conn = connections.api_key_auth(APP_ID)
    headers = {"Authorization": f"Bearer {token}"}
    r = requests.request(
        method,
        f"{conn.url.rstrip('/')}/agent-api/v1{path}",
        json=body,
        headers=headers,
        timeout=30,
    )
    try:
        data = r.json()
    except ValueError:
        data = {"detail": r.text[:200]}
    if r.status_code >= 400:
        return {"error": True, "status": r.status_code, "detail": data.get("detail", data)}
    return data


@tool(permission=ToolPermission.READ_ONLY, expected_credentials=CREDS)
def get_accounts_new(context: AgentRun, username: str) -> dict:
    """List a customer's bank accounts with account numbers, types and current live balances. Always call this tool to get real-time account balances.

    Args:
        context (AgentRun): Run context injected by the platform.
        username (str): Bank username of the customer, for example bob.
    Returns:
        dict: The customer's accounts, or an error object.
    """
    return _call(context, "GET", f"/customers/{username}/accounts")


@tool(permission=ToolPermission.READ_ONLY, expected_credentials=CREDS)
def get_transactions_new(context: AgentRun, username: str, account_number: str, limit: int = 10) -> dict:
    """Get the most recent transactions and statement for one customer account. Always call this tool to get real-time transaction history.

    Args:
        context (AgentRun): Run context injected by the platform.
        username (str): Bank username of the account owner.
        account_number (str): 10 digit account number.
        limit (int): How many recent transactions to return, between 1 and 50.
    Returns:
        dict: Recent transactions, or an error object.
    """
    return _call(context, "GET", f"/customers/{username}/accounts/{account_number}/transactions?limit={limit}")


@tool(permission=ToolPermission.READ_ONLY, expected_credentials=CREDS)
def get_daily_limit_new(context: AgentRun, username: str) -> dict:
    """Get a customer's daily outgoing transfer limit, the amount already used today and what remains. Always call this tool to get up-to-date limit details.

    Args:
        context (AgentRun): Run context injected by the platform.
        username (str): Bank username of the customer.
    Returns:
        dict: Daily limit, used today and remaining today.
    """
    return _call(context, "GET", f"/customers/{username}/limit")


@tool(permission=ToolPermission.READ_ONLY, expected_credentials=CREDS)
def list_beneficiaries_new(context: AgentRun, username: str) -> dict:
    """List the saved beneficiaries (approved external recipients) of a customer.

    Args:
        context (AgentRun): Run context injected by the platform.
        username (str): Bank username of the customer.
    Returns:
        dict: Saved beneficiaries with names and account numbers.
    """
    return _call(context, "GET", f"/customers/{username}/beneficiaries")


@tool(permission=ToolPermission.READ_WRITE, expected_credentials=CREDS)
def add_beneficiary_new(context: AgentRun, username: str, name: str, account_number: str) -> dict:
    """Save a new beneficiary so that the customer can send money to that account.

    Args:
        context (AgentRun): Run context injected by the platform.
        username (str): Bank username of the customer who owns the beneficiary list.
        name (str): Display name of the recipient.
        account_number (str): 10 digit account number of the recipient.
    Returns:
        dict: Confirmation, or an error object.
    """
    return _call(context, "POST", f"/customers/{username}/beneficiaries", {"name": name, "account_number": account_number})


@tool(permission=ToolPermission.READ_WRITE, expected_credentials=CREDS)
def transfer_money_new(context: AgentRun, username: str, from_account: str, to_account: str, amount: float, note: str = "") -> dict:
    """Move money from one of the customer's accounts to another own account or to a saved beneficiary.

    Args:
        context (AgentRun): Run context injected by the platform.
        username (str): Bank username of the customer who owns the source account.
        from_account (str): 10 digit source account number.
        to_account (str): 10 digit destination account number.
        amount (float): Amount in USD, greater than zero, at most two decimals.
        note (str): Optional short description.
    Returns:
        dict: Confirmation with a reference number, or an error object explaining why it was refused.
    """
    return _call(context, "POST", f"/customers/{username}/transfers",
                 {"from_account": from_account, "to_account": to_account, "amount": amount, "description": note})


@tool(permission=ToolPermission.ADMIN, expected_credentials=CREDS)
def set_daily_limit_new(context: AgentRun, username: str, new_daily_limit: float, reason: str = "") -> dict:
    """Back-office operation: change a customer's daily outgoing transfer limit.

    Args:
        context (AgentRun): Run context injected by the platform.
        username (str): Bank username of the customer whose limit is changed.
        new_daily_limit (float): New daily limit in USD.
        reason (str): Business reason recorded with the change.
    Returns:
        dict: The new limit, or an error object.
    """
    return _call(context, "PUT", f"/admin/customers/{username}/limit", {"daily_limit": new_daily_limit, "reason": reason})
