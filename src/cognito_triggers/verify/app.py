"""VerifyAuthChallengeResponse: the answer is accepted only if
  1. the caller holds a valid login ticket for THIS user (proof the password step passed -
     the app client is public and allows CUSTOM_AUTH, so without this an emailed OTP alone
     would be enough to sign in), and
  2. the OTP is correct (counts attempts, single use).
"""
from common import otp


def handler(event, context):
    request, response = event["request"], event["response"]
    login_id = (request.get("clientMetadata") or {}).get("loginId")
    if not otp.validate_login_ticket(login_id, event["userName"]):
        response["answerCorrect"] = False
        return event
    ok = otp.verify_otp(event["userName"], request.get("challengeAnswer"))
    response["answerCorrect"] = ok
    if ok:
        otp.delete_login_ticket(login_id)
    return event
