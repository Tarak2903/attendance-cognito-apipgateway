import base64
import json
import time

import pytest
import rsa

from authorizer import app

POOL = "ap-south-1_TESTPOOL"
CLIENT = "client123"
ISS = f"https://cognito-idp.ap-south-1.amazonaws.com/{POOL}"

PUB, PRIV = rsa.newkeys(1024)       # small key: test speed only
OTHER_PUB, OTHER_PRIV = rsa.newkeys(1024)


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def int_b64(n):
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("USER_POOL_ID", POOL)
    monkeypatch.setenv("CLIENT_ID", CLIENT)
    monkeypatch.setattr(app, "_fetch_jwks", lambda: [{"kid": "k1", "n": int_b64(PUB.n), "e": int_b64(PUB.e)}])
    app._jwks_cache.update(keys=None, fetched=0)


def make_token(key=PRIV, **over):
    claims = {"sub": "u1", "iss": ISS, "token_use": "access", "client_id": CLIENT,
              "exp": int(time.time()) + 600, "username": "alice", "cognito:groups": ["admin"]}
    claims.update(over)
    h, p = b64(json.dumps({"alg": "RS256", "kid": "k1"}).encode()), b64(json.dumps(claims).encode())
    return f"{h}.{p}.{b64(rsa.sign(f'{h}.{p}'.encode(), key, 'SHA-256'))}"


def call(token):
    return app.handler({"authorizationToken": f"Bearer {token}",
                        "methodArn": "arn:aws:execute-api:ap-south-1:123:api/dev/GET/me"}, None)


def test_valid_token_allowed_with_context():
    r = call(make_token())
    assert r["policyDocument"]["Statement"][0]["Effect"] == "Allow"
    assert r["policyDocument"]["Statement"][0]["Resource"] == "arn:aws:execute-api:ap-south-1:123:api/dev/*/*"
    assert r["context"] == {"sub": "u1", "username": "alice", "groups": "admin"}


@pytest.mark.parametrize("over", [
    {"exp": int(time.time()) - 5},
    {"iss": "https://evil.example.com"},
    {"client_id": "other"},
    {"token_use": "id"},
])
def test_bad_claims_rejected(over):
    with pytest.raises(Exception, match="Unauthorized"):
        call(make_token(**over))


def test_wrong_signing_key_rejected():
    with pytest.raises(Exception, match="Unauthorized"):
        call(make_token(key=OTHER_PRIV))


def test_tampered_payload_rejected():
    h, p, s = make_token().split(".")
    forged = b64(json.dumps({"sub": "admin", "iss": ISS, "token_use": "access",
                             "client_id": CLIENT, "exp": int(time.time()) + 600}).encode())
    with pytest.raises(Exception, match="Unauthorized"):
        call(f"{h}.{forged}.{s}")


@pytest.mark.parametrize("tok", ["", "garbage", "a.b.c"])
def test_malformed_rejected(tok):
    with pytest.raises(Exception, match="Unauthorized"):
        call(tok)
