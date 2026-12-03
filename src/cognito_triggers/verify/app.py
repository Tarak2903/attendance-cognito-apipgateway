from common import otp


def handler(event, context):
    request, response = event["request"], event["response"]
    ok = otp.verify_otp(event["userName"], request.get("challengeAnswer"))
    response["answerCorrect"] = ok
    if ok:
        otp.delete_login_ticket((request.get("clientMetadata") or {}).get("loginId"))
    return event
