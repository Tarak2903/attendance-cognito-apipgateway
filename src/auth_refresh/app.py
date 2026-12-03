"""POST /auth/refresh {refreshToken} -> new access + id tokens."""
import os

import boto3

from common.responses import error, parse_body, respond

idp = boto3.client("cognito-idp")


def handler(event, context):
    refresh = parse_body(event).get("refreshToken")
    if not refresh:
        return error(400, "MISSING_FIELDS", "refreshToken is required")
    try:
        resp = idp.initiate_auth(
            ClientId=os.environ["CLIENT_ID"],
            AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": refresh},
        )
    except idp.exceptions.NotAuthorizedException:
        return error(401, "INVALID_REFRESH_TOKEN")
    r = resp["AuthenticationResult"]
    return respond(200, {
        "status": "AUTHENTICATED",
        "accessToken": r["AccessToken"],
        "idToken": r["IdToken"],
        "expiresIn": r["ExpiresIn"],
        "tokenType": r["TokenType"],
    })
