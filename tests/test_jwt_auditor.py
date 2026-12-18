"""Unit tests for JWT RFC 8725 checks and OAuth 2.0 RFC 7636 PKCE validation."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import unittest

from jwt_auditor.cli import DEMO_PUBLIC_KEY_PEM, main
from jwt_auditor.oauth_audit import audit_oauth_trace, compute_pkce_s256
from jwt_auditor.token_audit import audit_jwt, b64url_encode, sign_hs_jwt


class JwtAuditTests(unittest.TestCase):
    def test_detects_case_varied_alg_none(self) -> None:
        hdr = b64url_encode(b'{"alg":"nOnE","typ":"JWT"}')
        pay = b64url_encode(b'{"sub":"admin","iss":"auth","aud":"app","exp":1900000000}')
        report = audit_jwt(f"{hdr}.{pay}.", now=1800000000)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("JWT_ALG_NONE", rule_ids)

    def test_detects_public_key_hmac_confusion(self) -> None:
        forged = sign_hs_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "root", "iss": "auth", "aud": "api", "exp": 1800000900},
            DEMO_PUBLIC_KEY_PEM,
        )
        report = audit_jwt(
            forged,
            now=1800000000,
            expected_alg="RS256",
            public_key_material=DEMO_PUBLIC_KEY_PEM,
        )
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("JWT_ALG_MISMATCH", rule_ids)
        self.assertIn("JWT_KEY_CONFUSION_CONFIRMED", rule_ids)

    def test_detects_weak_dictionary_secret_and_sensitive_claim(self) -> None:
        tok = sign_hs_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "u1", "password": "hunter2", "iss": "a", "aud": "b", "exp": 1800000500},
            b"changeme",
        )
        report = audit_jwt(tok, now=1800000000)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("JWT_WEAK_HMAC_SECRET", rule_ids)
        self.assertIn("JWT_SENSITIVE_PAYLOAD_CLAIM", rule_ids)

    def test_clean_hardened_token_produces_zero_findings(self) -> None:
        tok = sign_hs_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "u1", "iss": "https://id.example", "aud": "orders", "iat": 1000, "exp": 1600},
            b"K8#vP2$mN9!qR5@xL1^zW4&cT7*fB0yH",
        )
        report = audit_jwt(
            tok,
            now=1200,
            expected_alg="HS256",
            expected_iss="https://id.example",
            expected_aud="orders",
        )
        self.assertEqual(report.findings, [])


class OAuthPkceTests(unittest.TestCase):
    def test_rfc7636_appendix_b_s256_test_vector(self) -> None:
        # Official RFC 7636 Appendix B vector
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertEqual(
            compute_pkce_s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )

    def test_hardened_sample_file_has_zero_findings(self) -> None:
        sample = Path(__file__).resolve().parent.parent / "samples" / "oauth_hardened_trace.json"
        trace = json.loads(sample.read_text(encoding="utf-8"))
        report = audit_oauth_trace(trace)
        self.assertEqual(report.findings, [])

    def test_vulnerable_sample_file_catches_pkce_state_and_redirect_flaws(self) -> None:
        sample = Path(__file__).resolve().parent.parent / "samples" / "oauth_vulnerable_trace.json"
        trace = json.loads(sample.read_text(encoding="utf-8"))
        report = audit_oauth_trace(trace)
        rules = {f.rule_id for f in report.findings}
        self.assertIn("OAUTH_IMPLICIT_GRANT", rules)
        self.assertIn("OAUTH_STATE_MISMATCH", rules)
        self.assertIn("OAUTH_REDIRECT_URI_MISMATCH", rules)
        self.assertIn("OAUTH_PKCE_PLAIN_DOWNGRADE", rules)

    def test_cli_demo_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["demo", "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["hardened_jwt"]["findings"], [])
        self.assertEqual(data["hardened_oauth"]["findings"], [])


if __name__ == "__main__":
    unittest.main()
