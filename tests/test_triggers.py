import boto3
import pytest
from moto import mock_aws

from cognito_triggers.create import app as create
from cognito_triggers.define import app as define
from cognito_triggers.verify import app as verify
from common import mailer, otp


@pytest.fixture
def table():
    with mock_aws():
        ddb = boto3.resource("dynamodb")
        ddb.create_table(
            TableName="attendance-auth-test",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield


def define_event(session):
    return {"userName": "alice", "request": {"session": session}, "response": {}}


def test_define_first_step_issues_challenge():
    r = define.handler(define_event([]), None)["response"]
    assert r["challengeName"] == "CUSTOM_CHALLENGE" and not r["issueTokens"] and not r["failAuthentication"]


def test_define_success_issues_tokens():
    s = [{"challengeName": "CUSTOM_CHALLENGE", "challengeResult": True}]
    assert define.handler(define_event(s), None)["response"]["issueTokens"] is True


def test_define_fails_after_three_wrong():
    s = [{"challengeName": "CUSTOM_CHALLENGE", "challengeResult": False}] * 3
    assert define.handler(define_event(s), None)["response"]["failAuthentication"] is True


def test_define_retries_before_limit():
    s = [{"challengeName": "CUSTOM_CHALLENGE", "challengeResult": False}] * 2
    r = define.handler(define_event(s), None)["response"]
    assert r["challengeName"] == "CUSTOM_CHALLENGE" and not r["failAuthentication"]


def test_define_rejects_srp_and_unknown_user():
    srp = [{"challengeName": "SRP_A", "challengeResult": True}]
    assert define.handler(define_event(srp), None)["response"]["failAuthentication"] is True
    ev = define_event([])
    ev["request"]["userNotFound"] = True
    assert define.handler(ev, None)["response"]["failAuthentication"] is True


def create_event(session, login_id):
    return {
        "userName": "alice",
        "request": {
            "challengeName": "CUSTOM_CHALLENGE",
            "session": session,
            "clientMetadata": {"loginId": login_id},
            "userAttributes": {"email": "alice@example.com"},
        },
        "response": {},
    }


def test_create_sends_otp_once_and_verify_accepts_it(table, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send_otp_async", lambda to, code: sent.append((to, code)))
    lid = otp.create_login_ticket("alice")

    out = create.handler(create_event([], lid), None)
    assert len(sent) == 1 and sent[0][0] == "alice@example.com"
    assert out["response"]["publicChallengeParameters"]["destination"] == "a***@example.com"

    # a retry (non-empty session) must not email again
    create.handler(create_event([{"challengeName": "CUSTOM_CHALLENGE"}], lid), None)
    assert len(sent) == 1

    ok = {"userName": "alice", "request": {"challengeAnswer": sent[0][1], "clientMetadata": {"loginId": lid}}, "response": {}}
    assert verify.handler(ok, None)["response"]["answerCorrect"] is True
    assert otp.validate_login_ticket(lid, "alice") is False   # ticket consumed on success


def test_verify_rejects_wrong_code(table):
    otp.issue_otp("alice")
    lid = otp.create_login_ticket("alice")
    ev = {"userName": "alice", "request": {"challengeAnswer": "abcdef", "clientMetadata": {"loginId": lid}}, "response": {}}
    assert verify.handler(ev, None)["response"]["answerCorrect"] is False


def test_verify_requires_password_ticket_even_with_correct_otp(table):
    code = otp.issue_otp("alice")
    for lid in (None, "forged"):
        ev = {"userName": "alice", "request": {"challengeAnswer": code, "clientMetadata": {"loginId": lid} if lid else {}}, "response": {}}
        assert verify.handler(ev, None)["response"]["answerCorrect"] is False


def test_verify_ticket_must_belong_to_user(table):
    code = otp.issue_otp("alice")
    lid = otp.create_login_ticket("bob")
    ev = {"userName": "alice", "request": {"challengeAnswer": code, "clientMetadata": {"loginId": lid}}, "response": {}}
    assert verify.handler(ev, None)["response"]["answerCorrect"] is False
