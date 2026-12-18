"""CLI for auditing JWT bearer tokens and OAuth 2.0 flow traces."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from .oauth_audit import OAuthAuditReport, audit_oauth_trace, compute_pkce_s256
from .token_audit import (
    Finding,
    JwtAuditReport,
    JwtDecodeError,
    audit_jwt,
    b64url_encode,
    sign_hs_jwt,
)


DEMO_PUBLIC_KEY_PEM = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAL7fakeLabKeyMaterialForConfusionDemoOnly0123456789\n"
    b"-----END PUBLIC KEY-----\n"
)


def _format_findings(findings: list[Finding]) -> list[str]:
    if not findings:
        return ["  No policy findings."]
    lines: list[str] = []
    for idx, f in enumerate(findings, start=1):
        lines.append(f"  [{idx}] [{f.severity.upper()}] {f.rule_id}: {f.title} ({f.rfc_ref})")
        lines.append(f"      {f.detail}")
    return lines


def _print_jwt_report(label: str, report: JwtAuditReport) -> None:
    print(f"=== JWT Audit: {label} ===")
    print(f"Header : {json.dumps(report.header)}")
    print(f"Claims : {json.dumps(report.claims)}")
    print(f"Findings ({len(report.findings)}):")
    for line in _format_findings(report.findings):
        print(line)


def _print_oauth_report(label: str, report: OAuthAuditReport) -> None:
    print(f"=== OAuth 2.0 Flow Audit: {label} (client_id={report.client_id}) ===")
    print(f"Findings ({len(report.findings)}):")
    for line in _format_findings(report.findings):
        print(line)


def run_demo(out_format: str) -> int:
    now = 1_765_000_000

    # Demo 1: Vulnerable JWT combining RS256->HS256 key confusion, remote HTTP jku, traversal kid, and leaked secret claim.
    confused_jwt = sign_hs_jwt(
        {
            "alg": "HS256",
            "typ": "JWT",
            "kid": "../../dev/null",
            "jku": "http://attacker.example/jwks.json",
        },
        {
            "sub": "user-42",
            "role": "admin",
            "api_key": "sk-live-demo-dont-put-in-jwt",
        },
        DEMO_PUBLIC_KEY_PEM,
    )
    vuln_jwt_report = audit_jwt(
        confused_jwt,
        now=now,
        expected_alg="RS256",
        public_key_material=DEMO_PUBLIC_KEY_PEM,
    )

    # Demo 2: Hardened short-lived JWT (checked against strong external signing policy).
    strong_secret = b"v9R#2mK!8pL$5qZ@7xN&4cW*1bF^6hJ0yT3uD"
    hardened_jwt = sign_hs_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {
            "sub": "svc-billing",
            "iss": "https://auth.internal.example",
            "aud": "billing-api",
            "iat": now,
            "exp": now + 900,
        },
        strong_secret,
    )
    hardened_jwt_report = audit_jwt(
        hardened_jwt,
        now=now,
        expected_alg="HS256",
        expected_iss="https://auth.internal.example",
        expected_aud="billing-api",
    )

    # Demo 3: Vulnerable OAuth 2.0 trace vs Hardened PKCE S256 trace.
    vuln_oauth = audit_oauth_trace(
        {
            "authorization_request": {
                "client_id": "legacy-spa",
                "response_type": "code token",
                "redirect_uri": "http://app.example.com/callback/../open",
                "code_challenge": "plain-verifier-value",
                "code_challenge_method": "plain",
            },
            "authorization_callback": {},
            "token_request": {
                "client_id": "legacy-spa",
                "redirect_uri": "http://evil.example.com/steal",
            },
        }
    )

    good_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_hardened_pkce"
    hardened_oauth = audit_oauth_trace(
        {
            "authorization_request": {
                "client_id": "cli-workstation",
                "response_type": "code",
                "redirect_uri": "https://app.example.com/oauth/callback",
                "state": b64url_encode(b"16-bytes-csprng!1234"),
                "code_challenge": compute_pkce_s256(good_verifier),
                "code_challenge_method": "S256",
            },
            "authorization_callback": {
                "state": b64url_encode(b"16-bytes-csprng!1234"),
            },
            "token_request": {
                "client_id": "cli-workstation",
                "redirect_uri": "https://app.example.com/oauth/callback",
                "code_verifier": good_verifier,
            },
        }
    )

    if out_format == "json":
        print(
            json.dumps(
                {
                    "vulnerable_jwt": asdict(vuln_jwt_report),
                    "hardened_jwt": asdict(hardened_jwt_report),
                    "vulnerable_oauth": asdict(vuln_oauth),
                    "hardened_oauth": asdict(hardened_oauth),
                },
                indent=2,
            )
        )
    else:
        _print_jwt_report("forged key-confusion token", vuln_jwt_report)
        print()
        _print_jwt_report("hardened service token", hardened_jwt_report)
        print()
        _print_oauth_report("misconfigured OAuth trace", vuln_oauth)
        print()
        _print_oauth_report("hardened PKCE S256 trace", hardened_oauth)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jwt-auditor",
        description="Audit JWT bearer tokens (RFC 8725) and OAuth 2.0 PKCE traces (RFC 7636).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run built-in vulnerable vs hardened JWT and OAuth2 comparisons")
    p_demo.add_argument("--format", choices=("text", "json"), default="text")

    p_tok = sub.add_parser("token", help="Audit a compact JWT string")
    p_tok.add_argument("jwt", help="Compact three-part JWT string")
    p_tok.add_argument("--expected-alg", help="Pinned algorithm required by verifier (e.g. RS256)")
    p_tok.add_argument("--expected-iss", help="Expected issuer ('iss') claim")
    p_tok.add_argument("--expected-aud", help="Expected audience ('aud') claim")
    p_tok.add_argument("--public-key", type=Path, help="PEM public key path to test RS256->HS256 confusion")
    p_tok.add_argument("--format", choices=("text", "json"), default="text")

    p_oa = sub.add_parser("oauth", help="Audit an OAuth 2.0 JSON flow trace")
    p_oa.add_argument("trace_file", type=Path, help="Path to JSON OAuth trace file")
    p_oa.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        return run_demo(args.format)

    if args.command == "token":
        pub_bytes = args.public_key.read_bytes() if args.public_key else None
        try:
            report = audit_jwt(
                args.jwt,
                expected_alg=args.expected_alg,
                expected_iss=args.expected_iss,
                expected_aud=args.expected_aud,
                public_key_material=pub_bytes,
            )
        except (JwtDecodeError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        if args.format == "json":
            print(json.dumps(asdict(report), indent=2))
        else:
            _print_jwt_report("cli-input", report)
        return 0

    if args.command == "oauth":
        try:
            trace = json.loads(args.trace_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error reading trace: {exc}", file=sys.stderr)
            return 1
        report = audit_oauth_trace(trace)
        if args.format == "json":
            print(json.dumps(asdict(report), indent=2))
        else:
            _print_oauth_report(str(args.trace_file), report)
        return 0

    return 2
