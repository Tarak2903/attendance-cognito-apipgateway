"""POST /auth/signup - self-service registration (public).

  {"action": "register", "email", "password"}  -> Cognito emails a verification code
  {"action": "confirm",  "email", "code"}      -> account confirmed; user then signs in normally
  {"action": "resend",   "email"}              -> new verification code

The pool's own MFA rules apply afterwards: first sign-in enrols an authenticator app or
uses the emailed code, exactly like an admin-created user.
"""
import os

import boto3

from common.responses import error, parse_body, respond

idp = boto3.client("cognito-idp")


def handler(event, context):
    body = parse_body(event)
    email = str(body.get("email") or "").strip().lower()
    action = body.get("action")
    if not email or "@" not in email or len(email) > 254:
        return error(400, "INVALID_EMAIL", "A valid email address is required")
    try:
        if action == "register":
            return _register(email, str(body.get("password") or ""))
        if action == "confirm":
            return _confirm(email, str(body.get("code") or "").strip())
        if action == "resend":
            return _resend(email)
    except idp.exceptions.TooManyRequestsException:
        return error(429, "TOO_MANY_REQUESTS", "Too many attempts. Try again shortly.")
    except idp.exceptions.LimitExceededException:
        return error(429, "TOO_MANY_REQUESTS", "Too many attempts. Try again later.")
    return error(400, "INVALID_ACTION", "action must be register, confirm or resend")


def _register(email, password):
    if not password:
        return error(400, "MISSING_FIELDS", "password is required")
    try:
        idp.sign_up(
            ClientId=os.environ["CLIENT_ID"],
            Username=email,
            Password=password,
            UserAttributes=[{"Name": "email", "Value": email}],
        )
    except idp.exceptions.InvalidPasswordException as exc:
        return error(400, "WEAK_PASSWORD", _reason(exc))
    except idp.exceptions.InvalidParameterException as exc:
        return error(400, "INVALID_INPUT", _reason(exc))
    except idp.exceptions.UsernameExistsException:
        # An unconfirmed account can simply get a fresh code; a confirmed one is reported.
        try:
            idp.resend_confirmation_code(ClientId=os.environ["CLIENT_ID"], Username=email)
        except idp.exceptions.InvalidParameterException:
            return error(409, "ACCOUNT_EXISTS", "An account with this email already exists. Sign in instead.")
    return respond(200, {"status": "CONFIRMATION_REQUIRED", "email": email})


def _confirm(email, code):
    if not code:
        return error(400, "MISSING_FIELDS", "code is required")
    try:
        idp.confirm_sign_up(ClientId=os.environ["CLIENT_ID"], Username=email, ConfirmationCode=code)
    except idp.exceptions.CodeMismatchException:
        return error(400, "CODE_MISMATCH", "That code is not correct")
    except idp.exceptions.ExpiredCodeException:
        return error(400, "CODE_EXPIRED", "That code has expired. Request a new one.")
    except (idp.exceptions.UserNotFoundException, idp.exceptions.NotAuthorizedException):
        return error(400, "CODE_MISMATCH", "That code is not correct")
    return respond(200, {"status": "CONFIRMED"})


def _resend(email):
    try:
        idp.resend_confirmation_code(ClientId=os.environ["CLIENT_ID"], Username=email)
    except (idp.exceptions.UserNotFoundException, idp.exceptions.InvalidParameterException):
        pass  # do not reveal whether the account exists / is already confirmed
    return respond(200, {"status": "CONFIRMATION_REQUIRED", "email": email})


def _reason(exc):
    msg = str(exc.response.get("Error", {}).get("Message", ""))
    return msg.split(": ", 1)[-1] if msg else "Invalid input"
