import json
import os

import pytest
from botocore.stub import Stubber

os.environ.setdefault("CLIENT_ID", "client123")

from auth_signup import app  # noqa: E402


def call(body):
    resp = app.handler({"body": json.dumps(body)}, None)
    return resp["statusCode"], json.loads(resp["body"])


@pytest.fixture
def stub():
    with Stubber(app.idp) as s:
        yield s


def test_register_requires_valid_email():
    assert call({"action": "register", "email": "nope", "password": "x"})[0] == 400


def test_register_ok(stub):
    stub.add_response("sign_up", {"UserConfirmed": False, "UserSub": "u"}, {
        "ClientId": "client123", "Username": "a@b.com", "Password": "Pw#12345678",
        "UserAttributes": [{"Name": "email", "Value": "a@b.com"}],
    })
    status, body = call({"action": "register", "email": " A@B.com ", "password": "Pw#12345678"})
    assert (status, body["status"]) == (200, "CONFIRMATION_REQUIRED")


def test_register_weak_password(stub):
    stub.add_client_error("sign_up", "InvalidPasswordException", "Password did not conform with policy: too short")
    status, body = call({"action": "register", "email": "a@b.com", "password": "short"})
    assert (status, body["error"]) == (400, "WEAK_PASSWORD")


def test_register_existing_confirmed_account(stub):
    stub.add_client_error("sign_up", "UsernameExistsException")
    stub.add_client_error("resend_confirmation_code", "InvalidParameterException")
    status, body = call({"action": "register", "email": "a@b.com", "password": "Pw#12345678"})
    assert (status, body["error"]) == (409, "ACCOUNT_EXISTS")


def test_confirm_ok_and_wrong_code(stub):
    stub.add_response("confirm_sign_up", {})
    assert call({"action": "confirm", "email": "a@b.com", "code": "123456"}) == (200, {"status": "CONFIRMED"})
    stub.add_client_error("confirm_sign_up", "CodeMismatchException")
    assert call({"action": "confirm", "email": "a@b.com", "code": "000000"})[1]["error"] == "CODE_MISMATCH"


def test_resend_does_not_reveal_unknown_accounts(stub):
    stub.add_client_error("resend_confirmation_code", "UserNotFoundException")
    assert call({"action": "resend", "email": "ghost@b.com"})[0] == 200


def test_unknown_action():
    assert call({"action": "x", "email": "a@b.com"})[0] == 400
