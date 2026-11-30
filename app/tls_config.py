"""Outbound TLS settings for the core-banking / Vault connections.

DEMO NOTE: classical key-exchange and legacy protocol versions on purpose, so Quantum Safe Explorer reports them.
"""
from __future__ import annotations

import ssl

LEGACY_CIPHERS = "ECDHE-RSA-AES128-SHA:DHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA"
LEGACY_JWT_ALG = "RS256"  # RSA signature, quantum-vulnerable


def legacy_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers(LEGACY_CIPHERS)
    return ctx
