"""OTP + login-ticket storage in DynamoDB.

Items (single table, partition key `pk`, TTL attribute `ttl`):
  LOGIN#<loginId>  -> proof that the password step succeeded for `username`
  OTP#<username>   -> salted hash of the emailed OTP, attempt counter
DynamoDB TTL deletion is lazy (can lag up to ~48h), so expiry is always re-checked in code.
"""
import hashlib
import hmac
import os
import secrets
import time

import boto3

OTP_TTL_SECONDS = 300
LOGIN_TICKET_TTL_SECONDS = 300
MAX_ATTEMPTS = 3
RESEND_COOLDOWN_SECONDS = 60


class Throttled(Exception):
    pass


def _table():
    return boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def _now():
    return int(time.time())


def _norm(username):
    return (username or "").strip().lower()


# ------------------------------------------------------------------ login tickets
def create_login_ticket(username):
    """Called after the password was verified. Returns an unguessable bearer id."""
    login_id = secrets.token_urlsafe(32)
    _table().put_item(Item={
        "pk": f"LOGIN#{login_id}",
        "username": _norm(username),
        "ttl": _now() + LOGIN_TICKET_TTL_SECONDS,
    })
    return login_id


def validate_login_ticket(login_id, username):
    if not login_id:
        return False
    item = _table().get_item(Key={"pk": f"LOGIN#{login_id}"}).get("Item")
    if not item or int(item["ttl"]) < _now():
        return False
    return hmac.compare_digest(item["username"], _norm(username))


def delete_login_ticket(login_id):
    if login_id:
        _table().delete_item(Key={"pk": f"LOGIN#{login_id}"})


# ------------------------------------------------------------------ OTP
def _hash(code, salt):
    return hashlib.sha256((salt + code).encode()).hexdigest()


def issue_otp(username):
    """Create a new OTP and return the plaintext (to be emailed). Raises Throttled on rapid resend."""
    key = {"pk": f"OTP#{_norm(username)}"}
    table = _table()
    existing = table.get_item(Key=key).get("Item")
    now = _now()
    if existing and now - int(existing["createdAt"]) < RESEND_COOLDOWN_SECONDS:
        raise Throttled("THROTTLED")
    code = f"{secrets.randbelow(10 ** 6):06d}"
    salt = secrets.token_hex(8)
    table.put_item(Item={
        **key,
        "otpHash": _hash(code, salt),
        "salt": salt,
        "attempts": 0,
        "createdAt": now,
        "ttl": now + OTP_TTL_SECONDS,
    })
    return code


def verify_otp(username, code):
    """True only if a live OTP matches. Counts every attempt; single-use on success."""
    key = {"pk": f"OTP#{_norm(username)}"}
    table = _table()
    item = table.get_item(Key=key).get("Item")
    if not item or int(item["ttl"]) < _now() or int(item["attempts"]) >= MAX_ATTEMPTS:
        return False
    # Count the attempt first (atomic) so parallel guesses cannot exceed the limit.
    try:
        table.update_item(
            Key=key,
            UpdateExpression="ADD attempts :one",
            ConditionExpression="attribute_exists(pk) AND attempts < :max",
            ExpressionAttributeValues={":one": 1, ":max": MAX_ATTEMPTS},
        )
    except table.meta.client.exceptions.ConditionalCheckFailedException:
        return False
    ok = hmac.compare_digest(item["otpHash"], _hash(str(code or ""), item["salt"]))
    if ok:
        table.delete_item(Key=key)
    return ok
