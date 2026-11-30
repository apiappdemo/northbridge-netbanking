"""watsonx Orchestrate runtime client with Agentic Identity context propagation."""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from .config import Settings

log = logging.getLogger("netbanking.wxo")


class WxoError(Exception):
    pass


@dataclass
class AgentReply:
    text: str
    thread_id: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)


class WxoClient:
    def __init__(self, settings: Settings):
        self.s = settings
        self._token = ""
        self._exp = 0.0
        self._lock = asyncio.Lock()

    async def _bearer(self, http: httpx.AsyncClient) -> str:
        async with self._lock:
            if self._token and time.time() < self._exp - 60:
                return self._token
            r = await http.post(
                self.s.wxo_iam_url,
                data={"grant_type": "urn:ibm:params:oauth:grant-type:apikey", "apikey": self.s.wxo_api_key},
                headers={"Accept": "application/json"},
            )
            if r.status_code != 200:
                raise WxoError(f"IAM token request failed ({r.status_code})")
            body = r.json()
            self._token = body["access_token"]
            self._exp = time.time() + int(body.get("expires_in", 3000))
            return self._token

    async def ask(
        self,
        message: str,
        thread_id: str | None = None,
        task_token: str | None = None,
        signed_in_user: str | None = None,
        timeout: float = 120.0,
    ) -> AgentReply:
        if not self.s.wxo_configured:
            raise WxoError("watsonx Orchestrate is not configured.")
        base = f"{self.s.wxo_url}/v1/orchestrate"
        async with httpx.AsyncClient(timeout=30) as http:
            auth = {"Authorization": f"Bearer {await self._bearer(http)}"}
            payload: dict[str, Any] = {
                "message": {"role": "user", "content": message},
                "agent_id": self.s.wxo_agent_id,
            }
            if thread_id:
                payload["thread_id"] = thread_id
            ctx: dict[str, Any] = {}
            if task_token:
                ctx["agent_task_token"] = task_token
            if signed_in_user:
                ctx["signed_in_user"] = signed_in_user
            if ctx:
                payload["context"] = ctx

            r = await http.post(f"{base}/runs", json=payload, headers=auth)
            if r.status_code >= 300:
                raise WxoError(f"run start failed ({r.status_code}): {r.text[:200]}")
            started = r.json()
            run_id, thread = started["run_id"], started.get("thread_id", thread_id or "")
            deadline = time.time() + timeout
            while time.time() < deadline:
                await asyncio.sleep(1.5)
                g = await http.get(f"{base}/runs/{run_id}", headers=auth)
                if g.status_code >= 300:
                    raise WxoError(f"run poll failed ({g.status_code})")
                run = g.json()
                status = str(run.get("status", "")).lower()
                if status in ("completed", "succeeded"):
                    return AgentReply(_reply_text(run), thread, _tool_calls(run))
                if status in ("failed", "cancelled", "error"):
                    raise WxoError(f"agent run {status}: {str(run.get('last_error') or run.get('error') or '')[:200]}")
            raise WxoError("agent run timed out")


def _reply_text(run: dict) -> str:
    try:
        parts = run["result"]["data"]["message"]["content"]
        return "\n".join(p.get("text", "") for p in parts if p.get("type", "text") == "text").strip()
    except (KeyError, TypeError):
        return ""


def _tool_calls(run: dict) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    data = run.get("result", {}).get("data", {}) or {}
    for step in (data.get("message", {}) or {}).get("step_history") or data.get("step_history") or []:
        for d in step.get("step_details", []) or []:
            if d.get("type") == "tool_calls":
                for tc in d.get("tool_calls", []):
                    calls.append({"name": tc.get("name"), "args": tc.get("args")})
    return calls
