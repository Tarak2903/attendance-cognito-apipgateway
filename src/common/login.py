"""Shared logic: turn a Cognito password-step response into the 'choose a method' reply."""
import logging

from common import otp
from common.responses import error, respond

log = logging.getLogger()


def method_choice_response(resp, username):
    """`resp` is the InitiateAuth / RespondToAuthChallenge result after the password was accepted."""
    if "AuthenticationResult" in resp:
        # Pool MFA is ON, so this must never happen. Refuse rather than bypass MFA.
        log.error("Cognito returned tokens after password-only step; check MfaConfiguration")
        return error(500, "MISCONFIGURED", "Authentication is misconfigured")

    challenge = resp.get("ChallengeName")
    if challenge == "NEW_PASSWORD_REQUIRED":
        return respond(200, {"status": "NEW_PASSWORD_REQUIRED", "session": resp["Session"]})

    if challenge == "SOFTWARE_TOKEN_MFA":
        methods = ["TOTP", "EMAIL_OTP"]
    elif challenge == "MFA_SETUP":
        methods = ["TOTP_SETUP", "EMAIL_OTP"]
    else:
        log.error("Unexpected challenge %s", challenge)
        return error(500, "UNSUPPORTED_CHALLENGE")

    return respond(200, {
        "status": "CHOOSE_METHOD",
        "methods": methods,
        "session": resp["Session"],          # used by TOTP / TOTP_SETUP
        "loginId": otp.create_login_ticket(username),  # used by EMAIL_OTP
    })
