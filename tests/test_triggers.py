import boto3
import pytest
from moto import mock_aws

from cognito_triggers.create import app as create
from cognito_triggers.define import app as define
from cognito_triggers.verify import app as verify
from common import mailer, otp


def define_event(session):
    return {"request": {"session": session}, "response": {}}


def test_define_first_step_issues_challenge():
    r = define.handler(define_event([]), None)["response"]
    assert r["challengeName"] == "CUSTOM_CHALLENGE" and not r["issueTokens"]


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


def test_create_requires_valid_login_ticket(table, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send_otp", lambda to, code: sent.append((to, code)))
    with pytest.raises(Exception, match="INVALID_LOGIN"):
        create.handler(create_event([], "forged"), None)
    assert sent == []


def test_create_sends_otp_once_and_verify_accepts_it(table, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send_otp", lambda to, code: sent.append((to, code)))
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
    ev = {"userName": "alice", "request": {"challengeAnswer": "abcdef"}, "response": {}}
    assert verify.handler(ev, None)["response"]["answerCorrect"] is False
