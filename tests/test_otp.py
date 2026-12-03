import boto3
import pytest
from moto import mock_aws

from common import otp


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
        yield ddb.Table("attendance-auth-test")


def test_otp_roundtrip_is_single_use(table):
    code = otp.issue_otp("Alice")
    assert len(code) == 6 and code.isdigit()
    assert otp.verify_otp("alice", code) is True
    assert otp.verify_otp("alice", code) is False   # consumed


def test_plaintext_never_stored(table):
    code = otp.issue_otp("alice")
    item = table.get_item(Key={"pk": "OTP#alice"})["Item"]
    assert code not in str(item)


def test_wrong_code_locks_after_max_attempts(table):
    code = otp.issue_otp("alice")
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(otp.MAX_ATTEMPTS):
        assert otp.verify_otp("alice", wrong) is False
    assert otp.verify_otp("alice", code) is False   # locked even with the right code


def test_expired_otp_rejected(table, monkeypatch):
    code = otp.issue_otp("alice")
    monkeypatch.setattr(otp, "_now", lambda: otp.OTP_TTL_SECONDS + 10 ** 10)
    assert otp.verify_otp("alice", code) is False


def test_resend_throttled(table):
    otp.issue_otp("alice")
    with pytest.raises(otp.Throttled):
        otp.issue_otp("alice")


def test_login_ticket(table, monkeypatch):
    lid = otp.create_login_ticket("Alice")
    assert otp.validate_login_ticket(lid, "alice") is True
    assert otp.validate_login_ticket(lid, "bob") is False
    assert otp.validate_login_ticket("nope", "alice") is False
    otp.delete_login_ticket(lid)
    assert otp.validate_login_ticket(lid, "alice") is False


def test_login_ticket_expiry(table, monkeypatch):
    lid = otp.create_login_ticket("alice")
    monkeypatch.setattr(otp, "_now", lambda: 10 ** 11)
    assert otp.validate_login_ticket(lid, "alice") is False
