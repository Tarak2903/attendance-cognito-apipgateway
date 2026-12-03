"""API Gateway TOKEN authorizer: validates a Cognito *access* token.

Pure-Python RS256 verification (`rsa` package) keeps the deployment package free of native
wheels, so `sam build` works the same on Windows and in CI. JWKS is cached between invocations.
"""
import base64
import json
import os
import time
import urllib.request

import rsa

_jwks_cache = {"keys": None, "fetched": 0}
JWKS_TTL = 3600


def _b64(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _issuer():
    region = os.environ["USER_POOL_ID"].split("_")[0]
    return f"https://cognito-idp.{region}.amazonaws.com/{os.environ['USER_POOL_ID']}"


def _fetch_jwks():
    with urllib.request.urlopen(f"{_issuer()}/.well-known/jwks.json", timeout=5) as r:
        return json.loads(r.read())["keys"]


def _get_key(kid):
    now = time.time()
    if not _jwks_cache["keys"] or now - _jwks_cache["fetched"] > JWKS_TTL:
        _jwks_cache.update(keys=_fetch_jwks(), fetched=now)
    for k in _jwks_cache["keys"]:
        if k["kid"] == kid:
            return k
    # key rotation: refresh once
    _jwks_cache.update(keys=_fetch_jwks(), fetched=now)
    return next((k for k in _jwks_cache["keys"] if k["kid"] == kid), None)


def verify_token(token):
    """Returns the claims dict or raises ValueError."""
    try:
        h_b64, p_b64, s_b64 = token.split(".")
        header, claims = json.loads(_b64(h_b64)), json.loads(_b64(p_b64))
    except Exception:
        raise ValueError("malformed")
    if header.get("alg") != "RS256":
        raise ValueError("alg")
    jwk = _get_key(header.get("kid"))
    if not jwk:
        raise ValueError("kid")
    pub = rsa.PublicKey(int.from_bytes(_b64(jwk["n"]), "big"), int.from_bytes(_b64(jwk["e"]), "big"))
    try:
        if rsa.verify(f"{h_b64}.{p_b64}".encode(), _b64(s_b64), pub) != "SHA-256":
            raise ValueError("hash")
    except rsa.VerificationError:
        raise ValueError("signature")
    if claims.get("iss") != _issuer():
        raise ValueError("iss")
    if claims.get("token_use") != "access":
        raise ValueError("token_use")
    if claims.get("client_id") != os.environ["CLIENT_ID"]:
        raise ValueError("client_id")
    if int(claims.get("exp", 0)) < time.time():
        raise ValueError("expired")
    return claims


def handler(event, context):
    header = event.get("authorizationToken") or ""
    token = header[7:] if header.lower().startswith("bearer ") else header
    try:
        claims = verify_token(token.strip())
    except Exception:
        raise Exception("Unauthorized")   # API Gateway -> 401

    # Allow the whole API (result is cached per token for ReauthorizeEvery seconds).
    arn_parts = event["methodArn"].split("/")
    resource = "/".join(arn_parts[:2]) + "/*/*"
    return {
        "principalId": claims["sub"],
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow", "Resource": resource}],
        },
        "context": {
            "sub": claims["sub"],
            "username": claims.get("username", ""),
            "groups": ",".join(claims.get("cognito:groups", [])),
        },
    }
