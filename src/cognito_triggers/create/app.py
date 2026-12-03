"""CreateAuthChallenge: on the first challenge, require a valid login ticket (proof the
password step passed), generate + store the OTP and email it. Retries (session non-empty)
do not send another mail."""
from common import mailer, otp


def handler(event, context):
    request, response = event["request"], event["response"]
    if request.get("challengeName") != "CUSTOM_CHALLENGE":
        return event

    email = request.get("userAttributes", {}).get("email")

    if not request.get("session"):
        login_id = (request.get("clientMetadata") or {}).get("loginId")
        if not otp.validate_login_ticket(login_id, event["userName"]):
            raise Exception("INVALID_LOGIN")   # surfaced by Cognito as UserLambdaValidationException
        code = otp.issue_otp(event["userName"])   # raises Throttled("THROTTLED") on rapid resend
        mailer.send_otp(email, code)

    response["publicChallengeParameters"] = {"delivery": "EMAIL", "destination": mailer.mask_email(email)}
    response["privateChallengeParameters"] = {"type": "EMAIL_OTP"}
    response["challengeMetadata"] = "EMAIL_OTP"
    return event
