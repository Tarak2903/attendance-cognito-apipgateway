"""DefineAuthChallenge: email-OTP custom auth flow.

Flow: [] -> CUSTOM_CHALLENGE (OTP emailed) -> correct answer => tokens.
Wrong answer re-issues the challenge until MAX_ATTEMPTS failures, then the auth fails.

Note: Cognito does NOT pass ClientMetadata to Define/Create on the first InitiateAuth call
(verified in dev), only with RespondToAuthChallenge. The password-proof gate therefore lives in
VerifyAuthChallengeResponse.
"""
MAX_ATTEMPTS = 3


def handler(event, context):
    request, response = event["request"], event["response"]
    session = request.get("session") or []

    response["issueTokens"] = False
    response["failAuthentication"] = False

    # Only our OTP flow is allowed: reject SRP, unknown users, anything unexpected.
    if request.get("userNotFound") or any(s["challengeName"] != "CUSTOM_CHALLENGE" for s in session):
        response["failAuthentication"] = True
        return event

    if session and session[-1]["challengeResult"] is True:
        response["issueTokens"] = True
    elif sum(1 for s in session if s["challengeResult"] is False) >= MAX_ATTEMPTS:
        response["failAuthentication"] = True
    else:
        response["challengeName"] = "CUSTOM_CHALLENGE"
    return event
