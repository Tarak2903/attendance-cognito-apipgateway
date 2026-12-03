"""CreateAuthChallenge: generate + store the OTP and hand the email to the async mailer Lambda
(first call only; retries do not send another mail; must return within Cognito's ~5s limit). The login-ticket gate is enforced in DefineAuthChallenge, which runs first
and never issues CUSTOM_CHALLENGE without a valid ticket."""
from common import mailer, otp


def handler(event, context):
    request, response = event["request"], event["response"]
    if request.get("challengeName") != "CUSTOM_CHALLENGE":
        return event

    email = request.get("userAttributes", {}).get("email")

    if not request.get("session"):
        code = otp.issue_otp(event["userName"])   # raises Throttled("THROTTLED") on rapid resend
        mailer.send_otp_async(email, code)

    response["publicChallengeParameters"] = {"delivery": "EMAIL", "destination": mailer.mask_email(email)}
    response["privateChallengeParameters"] = {"type": "EMAIL_OTP"}
    response["challengeMetadata"] = "EMAIL_OTP"
    return event
