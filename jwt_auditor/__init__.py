"""Offline JWT (RFC 8725) and OAuth 2.0 PKCE (RFC 7636) security auditor."""

from .oauth_audit import OAuthAuditReport, audit_oauth_trace, compute_pkce_s256
from .token_audit import (
    Finding,
    JwtAuditReport,
    JwtDecodeError,
    audit_jwt,
    b64url_decode,
    b64url_encode,
    sign_hs_jwt,
)

__all__ = [
    "Finding",
    "JwtAuditReport",
    "JwtDecodeError",
    "OAuthAuditReport",
    "audit_jwt",
    "audit_oauth_trace",
    "b64url_decode",
    "b64url_encode",
    "compute_pkce_s256",
    "sign_hs_jwt",
]
