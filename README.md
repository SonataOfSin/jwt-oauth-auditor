# jwt-oauth-auditor

Offline security auditor for JSON Web Tokens (RFC 7519 / RFC 8725) and OAuth 2.0 Authorization Code + PKCE traces (RFC 7636 / RFC 9700). Built with the Python standard library to study authentication implementation bugs without sending live tokens to third-party web debuggers.

## Quick start

Requires Python 3.10 or newer.

```sh
# Compare built-in vulnerable vs hardened JWTs and OAuth 2.0 PKCE flows
python -m jwt_auditor demo

# Audit a compact JWT against an expected algorithm and public key (tests RS256 -> HS256 confusion)
python -m jwt_auditor token "<eyJ...>" --expected-alg RS256 --public-key server_pub.pem

# Audit an OAuth 2.0 request/callback/token JSON trace
python -m jwt_auditor oauth samples/oauth_vulnerable_trace.json
python -m jwt_auditor oauth samples/oauth_hardened_trace.json
```

Run the test suite (includes the RFC 7636 Appendix B `S256` vector):

```sh
python -m unittest discover -s tests -v
```

## Checks implemented

### JWT (RFC 8725 Best Current Practices)

- **Algorithm pinning and confusion (`JWT_ALG_NONE`, `JWT_ALG_MISMATCH`, `JWT_KEY_CONFUSION_CONFIRMED`)**: Flags case-insensitive `alg: none`, checks header `alg` against the verifier's expected policy, and tests whether an `HS256`/`HS384`/`HS512` MAC verifies using supplied asymmetric public-key bytes.
- **Header key-injection vectors (`JWT_REMOTE_KEY_URL`, `JWT_EMBEDDED_JWK`, `JWT_SUSPICIOUS_KID`)**: Flags `jku` and `x5u` remote key URLs, self-signed embedded `jwk` objects, and path traversal or SQL injection tokens inside `kid` (such as `../../dev/null`).
- **Weak HMAC secrets (`JWT_WEAK_HMAC_SECRET`)**: Tests symmetric signatures in constant time (`hmac.compare_digest`) against common placeholder secrets (`secret`, `changeme`, `jwt-secret`).
- **Claim hygiene and data exposure**: Flags missing or expired `exp`, lifetimes above policy bounds, missing or mismatched `iss` and `aud`, non-canonical Base64URL padding, and sensitive keys (`password`, `api_key`, `ssn`) placed inside unencrypted JWS payloads.

### OAuth 2.0 + PKCE (RFC 7636 & RFC 9700)

- **PKCE verification**: Recomputes $\text{BASE64URL}(\text{SHA256}(\text{code\_verifier}))$ and checks it against `code_challenge`, flagging missing PKCE, `plain` downgrades, and verifier length violations outside `43..128` characters.
- **Redirect and CSRF checks**: Flags `response_type=token` implicit grants, missing or mismatched `state` nonces, non-loopback `http://` redirect URIs, wildcards, dot-segment path traversal, and `redirect_uri` mismatches between the authorization and token endpoints.

## Safe use notes

- Only run weak-secret or key-confusion checks against applications and lab fixtures you own or have permission to test.
- Passing all offline structural checks does not prove an asymmetric `RS256` or `ES256` signature is valid against your identity provider's live JWKS keyset.
