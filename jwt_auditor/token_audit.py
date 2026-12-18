"""RFC 7519 / RFC 8725 JWT parser and security check suite."""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import re
import time
from typing import Any
from urllib.parse import urlparse


COMMON_WEAK_SECRETS: tuple[str, ...] = (
    "",
    "secret",
    "password",
    "123456",
    "changeme",
    "jwt-secret",
    "jwt_secret",
    "supersecret",
    "dev",
    "dev-secret",
    "development",
    "admin",
    "qwerty",
    "letmein",
)

SENSITIVE_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "ssn",
        "card_number",
        "cvv",
    }
)

HMAC_HASHES = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

SQLI_OR_TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/dev/null|['\";]|--|/\*)", re.IGNORECASE)


class JwtDecodeError(ValueError):
    """Raised when a compact JWS string cannot be split and decoded."""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    rfc_ref: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class JwtAuditReport:
    header: dict[str, Any]
    claims: dict[str, Any]
    signature_bytes: int
    findings: list[Finding]


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> tuple[bytes, bool]:
    """Return `(decoded_bytes, had_noncanonical_encoding)`."""
    has_padding = "=" in segment
    if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", segment):
        raise JwtDecodeError("Segment contains characters outside Base64URL alphabet")
    stripped = segment.rstrip("=")
    if len(stripped) % 4 == 1:
        raise JwtDecodeError("Invalid Base64URL length (mod 4 == 1)")
    padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    canonical = b64url_encode(raw)
    return raw, (has_padding or canonical != segment)


def sign_hs_jwt(header: dict[str, Any], claims: dict[str, Any], secret: bytes) -> str:
    alg = str(header.get("alg", "HS256"))
    digest_fn = HMAC_HASHES.get(alg)
    if digest_fn is None:
        raise ValueError(f"Unsupported HMAC algorithm: {alg}")
    h_seg = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_seg = b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_seg}.{p_seg}".encode("ascii")
    sig = hmac.new(secret, signing_input, digest_fn).digest()
    return f"{h_seg}.{p_seg}.{b64url_encode(sig)}"


def audit_jwt(
    token: str,
    *,
    now: int | None = None,
    expected_alg: str | None = None,
    expected_iss: str | None = None,
    expected_aud: str | None = None,
    public_key_material: bytes | None = None,
    weak_secrets: tuple[str, ...] = COMMON_WEAK_SECRETS,
    max_lifetime_sec: int = 86_400,
) -> JwtAuditReport:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise JwtDecodeError(f"Expected 3 dot-separated JWS segments, got {len(parts)}")

    h_raw, h_noncanon = b64url_decode(parts[0])
    p_raw, p_noncanon = b64url_decode(parts[1])
    s_raw, s_noncanon = b64url_decode(parts[2]) if parts[2] else (b"", False)

    try:
        header = json.loads(h_raw.decode("utf-8"))
        claims = json.loads(p_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JwtDecodeError(f"Header or payload is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise JwtDecodeError("JWT header and payload must be JSON objects")

    findings: list[Finding] = []
    current_ts = int(time.time()) if now is None else now
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    if h_noncanon or p_noncanon or s_noncanon:
        findings.append(
            Finding(
                rule_id="JWT_NONCANONICAL_B64URL",
                severity="low",
                title="Non-canonical Base64URL encoding",
                detail="Token includes '=' padding or non-zero trailing padding bits.",
                rfc_ref="RFC 7515 Section 2",
            )
        )

    raw_alg = header.get("alg")
    alg = str(raw_alg) if raw_alg is not None else ""

    # 1. alg: none / missing alg
    if not alg or alg.lower() == "none":
        findings.append(
            Finding(
                rule_id="JWT_ALG_NONE",
                severity="critical",
                title="Unauthenticated 'none' algorithm in JWS header",
                detail=f"Header declares alg={raw_alg!r}; naive verifiers accept forged claims without a signature.",
                rfc_ref="RFC 8725 Section 3.1",
            )
        )

    # 2. Expected algorithm mismatch / asymmetric -> symmetric confusion
    if expected_alg and alg != expected_alg:
        sev = "critical" if expected_alg.startswith(("RS", "ES", "PS", "Ed")) and alg in HMAC_HASHES else "high"
        findings.append(
            Finding(
                rule_id="JWT_ALG_MISMATCH",
                severity=sev,
                title="Token algorithm differs from pinned verifier policy",
                detail=f"Verifier policy expects {expected_alg}, but token header specifies {alg!r}.",
                rfc_ref="RFC 8725 Section 3.1",
            )
        )

    # 3. Direct RS256 -> HS256 public-key HMAC confusion test
    if alg in HMAC_HASHES and public_key_material is not None:
        digest_fn = HMAC_HASHES[alg]
        candidate_variants = {
            public_key_material,
            public_key_material.strip(),
            public_key_material.strip() + b"\n",
        }
        for candidate in candidate_variants:
            expected_mac = hmac.new(candidate, signing_input, digest_fn).digest()
            if hmac.compare_digest(expected_mac, s_raw):
                findings.append(
                    Finding(
                        rule_id="JWT_KEY_CONFUSION_CONFIRMED",
                        severity="critical",
                        title="HMAC signature verified using asymmetric public key bytes",
                        detail=(
                            f"Token is signed with {alg} using the supplied public key as an HMAC secret "
                            "(algorithm confusion attack)."
                        ),
                        rfc_ref="RFC 8725 Section 2.1",
                    )
                )
                break

    # 4. Weak HMAC secret check
    if alg in HMAC_HASHES and s_raw:
        digest_fn = HMAC_HASHES[alg]
        for candidate_str in weak_secrets:
            expected_mac = hmac.new(candidate_str.encode("utf-8"), signing_input, digest_fn).digest()
            if hmac.compare_digest(expected_mac, s_raw):
                shown = "<empty string>" if candidate_str == "" else f"'{candidate_str}'"
                findings.append(
                    Finding(
                        rule_id="JWT_WEAK_HMAC_SECRET",
                        severity="critical",
                        title="HMAC signature cracked with default/weak secret",
                        detail=f"Signature matched dictionary secret {shown}; attackers can mint arbitrary tokens.",
                        rfc_ref="RFC 8725 Section 3.5",
                    )
                )
                break

    # 5. Dangerous key-discovery header parameters (jku, x5u, jwk, kid)
    for url_hdr in ("jku", "x5u"):
        if url_hdr in header:
            val = str(header[url_hdr])
            parsed = urlparse(val)
            scheme_note = "over cleartext HTTP" if parsed.scheme != "https" else f"to host '{parsed.netloc}'"
            findings.append(
                Finding(
                    rule_id="JWT_REMOTE_KEY_URL",
                    severity="critical" if parsed.scheme != "https" else "high",
                    title=f"Header contains remote key URL ({url_hdr})",
                    detail=f"Dynamic key fetch ({url_hdr}={val!r} {scheme_note}) enables SSRF and rogue key signing unless strictly allowlisted.",
                    rfc_ref="RFC 8725 Section 3.10",
                )
            )

    if "jwk" in header:
        findings.append(
            Finding(
                rule_id="JWT_EMBEDDED_JWK",
                severity="high",
                title="Self-contained 'jwk' public key embedded in header",
                detail="Verifiers trusting an attacker-supplied header 'jwk' accept self-signed tokens.",
                rfc_ref="RFC 8725 Section 3.10",
            )
        )

    if "kid" in header:
        kid_val = str(header["kid"])
        if SQLI_OR_TRAVERSAL_RE.search(kid_val):
            findings.append(
                Finding(
                    rule_id="JWT_SUSPICIOUS_KID",
                    severity="high",
                    title="Path traversal or injection pattern in 'kid' header",
                    detail=f"Header kid={kid_val!r} contains filesystem traversal or SQL metacharacters.",
                    rfc_ref="RFC 7515 Section 4.1.4",
                )
            )

    # 6. Temporal & audience/issuer claim hygiene
    exp = claims.get("exp")
    iat = claims.get("iat")
    nbf = claims.get("nbf")

    if exp is None:
        findings.append(
            Finding(
                rule_id="JWT_MISSING_EXP",
                severity="high",
                title="Missing 'exp' expiration claim",
                detail="Bearer token never expires unless revoked out-of-band.",
                rfc_ref="RFC 8725 Section 3.8",
            )
        )
    elif not isinstance(exp, (int, float)):
        findings.append(
            Finding(
                rule_id="JWT_INVALID_EXP",
                severity="medium",
                title="Non-numeric 'exp' claim",
                detail=f"Expected NumericDate integer for 'exp', got {type(exp).__name__}.",
                rfc_ref="RFC 7519 Section 4.1.4",
            )
        )
    else:
        if exp <= current_ts:
            findings.append(
                Finding(
                    rule_id="JWT_EXPIRED",
                    severity="medium",
                    title="Token is expired",
                    detail=f"Token expired {int(current_ts - exp)}s ago (exp={int(exp)}, now={current_ts}).",
                    rfc_ref="RFC 7519 Section 4.1.4",
                )
            )
        if isinstance(iat, (int, float)) and (exp - iat) > max_lifetime_sec:
            findings.append(
                Finding(
                    rule_id="JWT_EXCESSIVE_LIFETIME",
                    severity="medium",
                    title="Excessive bearer token lifetime",
                    detail=f"Lifetime is {int(exp - iat)}s, exceeding policy maximum of {max_lifetime_sec}s.",
                    rfc_ref="RFC 8725 Section 3.8",
                )
            )

    if isinstance(nbf, (int, float)) and nbf > current_ts + 60:
        findings.append(
            Finding(
                rule_id="JWT_NOT_YET_VALID",
                severity="low",
                title="Token 'nbf' (not-before) lies in the future",
                detail=f"nbf={int(nbf)} is {int(nbf - current_ts)}s ahead of evaluation timestamp.",
                rfc_ref="RFC 7519 Section 4.1.5",
            )
        )

    for scope_claim, expected_val, rfc_sec in (
        ("iss", expected_iss, "RFC 8725 Section 3.8"),
        ("aud", expected_aud, "RFC 8725 Section 3.9"),
    ):
        actual = claims.get(scope_claim)
        if actual is None:
            findings.append(
                Finding(
                    rule_id=f"JWT_MISSING_{scope_claim.upper()}",
                    severity="medium",
                    title=f"Missing '{scope_claim}' claim",
                    detail=f"Without '{scope_claim}', tokens from one service or tenant can be replayed against another.",
                    rfc_ref=rfc_sec,
                )
            )
        elif expected_val is not None:
            valid = (expected_val in actual) if isinstance(actual, list) else (actual == expected_val)
            if not valid:
                findings.append(
                    Finding(
                        rule_id=f"JWT_MISMATCH_{scope_claim.upper()}",
                        severity="high",
                        title=f"Claim '{scope_claim}' does not match relying-party policy",
                        detail=f"Expected {expected_val!r}, token carries {actual!r}.",
                        rfc_ref=rfc_sec,
                    )
                )

    # 7. Plaintext secret / PII leakage inside unencrypted JWS payload
    leaked_keys = sorted(
        key for key in claims.keys() if key.lower() in SENSITIVE_CLAIM_KEYS
    )
    if leaked_keys:
        findings.append(
            Finding(
                rule_id="JWT_SENSITIVE_PAYLOAD_CLAIM",
                severity="high",
                title="Sensitive field stored inside unencrypted JWS payload",
                detail=(
                    f"JWS payloads are Base64URL-encoded, not encrypted; remove sensitive claim(s): "
                    f"{', '.join(leaked_keys)}."
                ),
                rfc_ref="RFC 8725 Section 2.5",
            )
        )

    return JwtAuditReport(
        header=header,
        claims=claims,
        signature_bytes=len(s_raw),
        findings=findings,
    )
