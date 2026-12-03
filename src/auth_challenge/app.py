"""POST /auth/challenge - second factor + first-login password change.

method = NEW_PASSWORD : {username, session, newPassword}            -> CHOOSE_METHOD
method = TOTP         : {username, session, code}                   -> tokens
method = EMAIL_OTP    : step 1 {username, loginId}                  -> {status: OTP_SENT, session}
                        step 2 {username, loginId, session, code}   -> tokens (or INVALID_CODE + new session)
"""
import os

import boto3

from common.login import method_choice_response
from common.responses import error, parse_body, respond, tokens

idp = boto3.client("cognito-idp")


def _client_id():
    return os.environ["CLIENT_ID"]


def handler(event, context):
    body = parse_body(event)
    method = body.get("method")
    username = body.get("username")
    if not method or not username:
        return error(400, "MISSING_FIELDS", "method and username are required")
    try:
        if method == "NEW_PASSWORD":
            return _new_password(body, username)
        if method == "TOTP":
            return _totp(body, username)
        if method == "EMAIL_OTP":
            return _email_otp(body, username)
        return error(400, "UNKNOWN_METHOD")
    except (idp.exceptions.NotAuthorizedException, idp.exceptions.ExpiredCodeException):
        return error(401, "NOT_AUTHORIZED", "Session expired or too many attempts; sign in again")
    except idp.exceptions.CodeMismatchException:
        return error(401, "INVALID_CODE")
    except idp.exceptions.InvalidPasswordException as e:
        return error(400, "INVALID_PASSWORD", str(e))
    except idp.exceptions.TooManyRequestsException:
        return error(429, "TOO_MANY_REQUESTS")
    except idp.exceptions.UserLambdaValidationException as e:
        if "THROTTLED" in str(e):
            return error(429, "OTP_RESEND_THROTTLED", "Please wait a minute before requesting another code")
        return error(401, "NOT_AUTHORIZED", "Sign in again")


def _new_password(body, username):
    if not body.get("session") or not body.get("newPassword"):
        return error(400, "MISSING_FIELDS", "session and newPassword are required")
    resp = idp.respond_to_auth_challenge(
        ClientId=_client_id(),
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=body["session"],
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": body["newPassword"]},
    )
    return method_choice_response(resp, username)


def _totp(body, username):
    if not body.get("session") or not body.get("code"):
        return error(400, "MISSING_FIELDS", "session and code are required")
    resp = idp.respond_to_auth_challenge(
        ClientId=_client_id(),
        ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=body["session"],
        ChallengeResponses={"USERNAME": username, "SOFTWARE_TOKEN_MFA_CODE": str(body["code"])},
    )
    return respond(200, tokens(resp["AuthenticationResult"]))


def _email_otp(body, username):
    login_id = body.get("loginId")
    if not login_id:
        return error(400, "MISSING_FIELDS", "loginId is required")
    meta = {"loginId": login_id}

    if not body.get("code"):   # step 1: start the custom flow -> Create trigger emails the OTP
        resp = idp.initiate_auth(
            ClientId=_client_id(),
            AuthFlow="CUSTOM_AUTH",
            AuthParameters={"USERNAME": username},
            ClientMetadata=meta,
        )
        return respond(200, {
            "status": "OTP_SENT",
            "session": resp["Session"],
            **resp.get("ChallengeParameters", {}),
        })

    if not body.get("session"):
        return error(400, "MISSING_FIELDS", "session is required with code")
    resp = idp.respond_to_auth_challenge(
        ClientId=_client_id(),
        ChallengeName="CUSTOM_CHALLENGE",
        Session=body["session"],
        ChallengeResponses={"USERNAME": username, "ANSWER": str(body["code"])},
        ClientMetadata=meta,
    )
    if "AuthenticationResult" in resp:
        return respond(200, tokens(resp["AuthenticationResult"]))
    # Wrong code but attempts remain: Cognito re-issues the challenge with a fresh session.
    return error(401, "INVALID_CODE", "Incorrect code", session=resp["Session"])
