"""POST /auth/login  {username, password}
Verifies the password with Cognito (USER_PASSWORD_AUTH; pool MFA is ON so no tokens are issued here)
and returns the second-factor choices."""
import os

import boto3

from common.login import method_choice_response
from common.responses import error, parse_body

idp = boto3.client("cognito-idp")


def handler(event, context):
    body = parse_body(event)
    username, password = body.get("username"), body.get("password")
    if not username or not password:
        return error(400, "MISSING_FIELDS", "username and password are required")
    try:
        resp = idp.initiate_auth(
            ClientId=os.environ["CLIENT_ID"],
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )
    except (idp.exceptions.NotAuthorizedException, idp.exceptions.UserNotFoundException):
        return error(401, "INVALID_CREDENTIALS", "Incorrect username or password")
    except idp.exceptions.PasswordResetRequiredException:
        return error(403, "PASSWORD_RESET_REQUIRED")
    except idp.exceptions.TooManyRequestsException:
        return error(429, "TOO_MANY_REQUESTS")
    return method_choice_response(resp, username)
