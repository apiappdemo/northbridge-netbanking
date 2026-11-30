#!/usr/bin/env python3
"""Talk to the deployed Northbridge Governed Assistant (_new) through the wxO runtime API.

Usage:  scripts/ask_new.py <signed_in_user> <role> "<message>" [--thread <id>] [--raw]
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.request

AGENT = os.environ.get("WXO_AGENT_ID", "northbridge_assistant_new")
CFG = os.path.expanduser("~/.config/orchestrate/config.yaml")
CRED = os.path.expanduser("~/.cache/orchestrate/credentials.yaml")


def _env():
    try:
        cfg = open(CFG).read()
        env = re.search(r"active_environment:\s*(\S+)", cfg).group(1)
        url = re.search(env + r":\s*\n\s*wxo_url:\s*(\S+)", cfg).group(1)
        cred = open(CRED).read()
        tok = re.search(env + r":\s*\n\s*wxo_mcsp_token:\s*(\S+)", cred).group(1)
        return url.rstrip("/"), tok
    except Exception as exc:
        print(f"Error reading orchestrate credentials: {exc}. Run 'orchestrate env activate <env>' first.", file=sys.stderr)
        sys.exit(1)


def call(method, url, tok, body=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("user")
    ap.add_argument("role", choices=["customer", "admin"])
    ap.add_argument("message")
    ap.add_argument("--thread")
    ap.add_argument("--raw", action="store_true")
    a = ap.parse_args()
    base, tok = _env()

    body = {
        "message": {"role": "user", "content": a.message},
        "agent_id": AGENT,
    }
    if a.thread:
        body["thread_id"] = a.thread

    print(f"=== Invoking Governed Assistant as user='{a.user}' (role='{a.role}') ===")
    run = call("POST", f"{base}/v1/orchestrate/runs", tok, body)
    rid = run["run_id"]
    for _ in range(80):
        time.sleep(2)
        r = call("GET", f"{base}/v1/orchestrate/runs/{rid}", tok)
        if str(r.get("status")).lower() in ("completed", "succeeded", "failed", "error", "cancelled"):
            break

    if a.raw:
        print(json.dumps(r, indent=1)[:6000])

    data = r.get("result", {}).get("data", {})
    try:
        text = "\n".join(p.get("text", "") for p in data["message"]["content"])
    except Exception:
        text = f"(no text) status={r.get('status')} err={r.get('last_error')}"

    print(f"Status: {r.get('status')} | Thread: {run.get('thread_id')}")
    print("\nGoverned Tool Invocations:")
    for s in (data.get("message", {}).get("step_history") or data.get("step_history") or []):
        for d in s.get("step_details", []) or []:
            if d.get("type") == "tool_calls":
                for tc in d.get("tool_calls", []):
                    print("  ->", tc.get("name"), json.dumps(tc.get("args")))
            elif d.get("type") == "tool_response":
                print("     <-", d.get("name"), str(d.get("content"))[:300])

    print("\nAssistant Final Response:\n" + text)


if __name__ == "__main__":
    sys.exit(main())
