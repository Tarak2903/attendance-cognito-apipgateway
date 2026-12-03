"""POST /auth/mfa/totp/setup - enrol an authenticator app during login (MFA_SETUP challenge).

action = start  : {session}                    -> {secretCode, otpauthUri, session}
action = verify : {username, session, code}    -> tokens
"""
import os
from urllib.parse import quote

import boto3

from common.responses import error, parse_body, respond, tokens

idp = boto3.client("cognito-idp")
ISSUER = "Attendance"


def handler(event, context):
    body = parse_body(event)
    action, session = body.get("action"), body.get("session")
    if not session:
        return error(400, "MISSING_FIELDS", "session is required")
    try:
        if action == "start":
            return _start(body, session)
        if action == "verify":
            return _verify(body, session)
        return error(400, "UNKNOWN_ACTION")
    except (idp.exceptions.NotAuthorizedException, idp.exceptions.ExpiredCodeException):
        return error(401, "NOT_AUTHORIZED", "Session expired; sign in again")
    except idp.exceptions.CodeMismatchException:
        return error(401, "INVALID_CODE")
    except idp.exceptions.EnableSoftwareTokenMFAException:
        return error(401, "INVALID_CODE")


def _start(body, session):
    resp = idp.associate_software_token(Session=session)
    secret = resp["SecretCode"]
    label = quote(f"{ISSUER}:{body.get('username', '')}")
    return respond(200, {
        "secretCode": secret,
        "otpauthUri": f"otpauth://totp/{label}?secret={secret}&issuer={ISSUER}",
        "session": resp["Session"],
    })


def _verify(body, session):
    username, code = body.get("username"), body.get("code")
    if not username or not code:
        return error(400, "MISSING_FIELDS", "username and code are required")
    ver = idp.verify_software_token(Session=session, UserCode=str(code), FriendlyDeviceName="Authenticator")
    if ver.get("Status") != "SUCCESS":
        return error(401, "INVALID_CODE")
    resp = idp.respond_to_auth_challenge(
        ClientId=os.environ["CLIENT_ID"],
        ChallengeName="MFA_SETUP",
        Session=ver["Session"],
        ChallengeResponses={"USERNAME": username},
    )
    return respond(200, tokens(resp["AuthenticationResult"]))
