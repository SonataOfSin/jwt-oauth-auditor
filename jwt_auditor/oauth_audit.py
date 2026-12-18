"""OAuth 2.0 Authorization Code + PKCE (RFC 7636 / OAuth Security BCP) flow trace auditor."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any
from urllib.parse import urlparse

from .token_audit import Finding, b64url_encode


LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]"})


@dataclass(frozen=True)
class OAuthAuditReport:
    client_id: str
    findings: list[Finding]


def compute_pkce_s256(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return b64url_encode(digest)


def audit_oauth_trace(trace: dict[str, Any]) -> OAuthAuditReport:
    """Audit a JSON trace with `authorization_request`, `authorization_callback`, and `token_request`."""
    auth_req = trace.get("authorization_request") or {}
    callback = trace.get("authorization_callback") or {}
    token_req = trace.get("token_request") or {}

    client_id = str(auth_req.get("client_id") or token_req.get("client_id") or "unknown")
    findings: list[Finding] = []

    response_type = str(auth_req.get("response_type", ""))
    if "token" in response_type.split():
        findings.append(
            Finding(
                rule_id="OAUTH_IMPLICIT_GRANT",
                severity="high",
                title="Deprecated OAuth 2.0 Implicit flow exposes access token in URL fragment",
                detail=f"authorization_request uses response_type={response_type!r}; migrate to response_type='code' with PKCE.",
                rfc_ref="RFC 9700 Section 2.1.2",
            )
        )

    # State / CSRF protection
    req_state = auth_req.get("state")
    cb_state = callback.get("state")
    if not req_state:
        findings.append(
            Finding(
                rule_id="OAUTH_MISSING_STATE",
                severity="high",
                title="Missing 'state' parameter on authorization request",
                detail="Leaves the OAuth callback vulnerable to login/account-linking CSRF.",
                rfc_ref="RFC 6749 Section 10.12",
            )
        )
    else:
        req_state_str = str(req_state)
        if len(req_state_str) < 16:
            findings.append(
                Finding(
                    rule_id="OAUTH_SHORT_STATE",
                    severity="medium",
                    title="Low-length 'state' nonce",
                    detail=f"state parameter is {len(req_state_str)} characters; use at least 128 bits (22+ Base64URL chars) of CSPRNG entropy.",
                    rfc_ref="RFC 6749 Section 10.12",
                )
            )
        if cb_state is not None and str(cb_state) != req_state_str:
            findings.append(
                Finding(
                    rule_id="OAUTH_STATE_MISMATCH",
                    severity="critical",
                    title="Callback 'state' does not match authorization request",
                    detail="Client accepted or recorded a callback whose state differed from the initiated session.",
                    rfc_ref="RFC 9700 Section 4.7",
                )
            )

    # Redirect URI validation
    auth_redirect = str(auth_req.get("redirect_uri", ""))
    token_redirect = str(token_req.get("redirect_uri", ""))
    if not auth_redirect:
        findings.append(
            Finding(
                rule_id="OAUTH_MISSING_REDIRECT_URI",
                severity="medium",
                title="Authorization request omits explicit 'redirect_uri'",
                detail="Always pin an exact pre-registered redirect_uri in authorization requests.",
                rfc_ref="RFC 9700 Section 4.1",
            )
        )
    else:
        _check_redirect_uri(auth_redirect, findings)
        if token_redirect and token_redirect != auth_redirect:
            findings.append(
                Finding(
                    rule_id="OAUTH_REDIRECT_URI_MISMATCH",
                    severity="critical",
                    title="Mismatched 'redirect_uri' between authorization and token exchange",
                    detail=f"Auth request used {auth_redirect!r} while token request sent {token_redirect!r}.",
                    rfc_ref="RFC 6749 Section 4.1.3",
                )
            )

    # PKCE checks (RFC 7636)
    challenge = auth_req.get("code_challenge")
    method = str(auth_req.get("code_challenge_method", "plain" if challenge else ""))
    verifier = token_req.get("code_verifier")

    if not challenge:
        findings.append(
            Finding(
                rule_id="OAUTH_MISSING_PKCE",
                severity="high",
                title="Authorization request lacks PKCE 'code_challenge'",
                detail="Without PKCE S256, intercepted authorization codes can be redeemed by an attacker.",
                rfc_ref="RFC 9700 Section 2.1.1",
            )
        )
    else:
        if method != "S256":
            findings.append(
                Finding(
                    rule_id="OAUTH_PKCE_PLAIN_DOWNGRADE",
                    severity="high",
                    title="PKCE uses 'plain' or non-S256 challenge method",
                    detail=f"code_challenge_method={method!r} offers no protection once the authorization request is observed; require 'S256'.",
                    rfc_ref="RFC 7636 Section 4.2",
                )
            )
        if not verifier:
            findings.append(
                Finding(
                    rule_id="OAUTH_MISSING_CODE_VERIFIER",
                    severity="high",
                    title="Token exchange omits PKCE 'code_verifier'",
                    detail="Authorization request set a code_challenge, but token_request omitted code_verifier.",
                    rfc_ref="RFC 7636 Section 4.5",
                )
            )
        else:
            verifier_str = str(verifier)
            if not (43 <= len(verifier_str) <= 128):
                findings.append(
                    Finding(
                        rule_id="OAUTH_PKCE_VERIFIER_LENGTH",
                        severity="medium",
                        title="PKCE 'code_verifier' length violates RFC 7636 bounds (43..128)",
                        detail=f"code_verifier length is {len(verifier_str)} characters.",
                        rfc_ref="RFC 7636 Section 4.1",
                    )
                )
            if method == "S256":
                derived = compute_pkce_s256(verifier_str)
                if derived != str(challenge):
                    findings.append(
                        Finding(
                            rule_id="OAUTH_PKCE_S256_MISMATCH",
                            severity="critical",
                            title="PKCE S256 verification failed",
                            detail=f"BASE64URL(SHA256(code_verifier))={derived!r} != code_challenge={challenge!r}.",
                            rfc_ref="RFC 7636 Section 4.6",
                        )
                    )

    return OAuthAuditReport(client_id=client_id, findings=findings)


def _check_redirect_uri(uri: str, findings: list[Finding]) -> None:
    if "*" in uri:
        findings.append(
            Finding(
                rule_id="OAUTH_WILDCARD_REDIRECT",
                severity="critical",
                title="Wildcard character in 'redirect_uri'",
                detail=f"redirect_uri={uri!r} contains '*', enabling subdomain or path code theft.",
                rfc_ref="RFC 9700 Section 4.1.1",
            )
        )
    parsed = urlparse(uri)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host not in LOOPBACK_HOSTS:
        findings.append(
            Finding(
                rule_id="OAUTH_INSECURE_REDIRECT_SCHEME",
                severity="high",
                title="Non-loopback 'redirect_uri' uses cleartext HTTP",
                detail=f"redirect_uri={uri!r} transmits authorization codes over unencrypted HTTP.",
                rfc_ref="RFC 6749 Section 3.1.2.1",
            )
        )
    if "/.." in parsed.path or "\\.." in parsed.path:
        findings.append(
            Finding(
                rule_id="OAUTH_REDIRECT_PATH_TRAVERSAL",
                severity="high",
                title="Dot-segment path traversal in 'redirect_uri'",
                detail=f"redirect_uri={uri!r} can chain with open redirects on the client origin.",
                rfc_ref="RFC 9700 Section 4.1.1",
            )
        )
