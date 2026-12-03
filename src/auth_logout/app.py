"""POST /auth/logout (protected) - revokes all of the user's refresh tokens (global sign-out)."""
import boto3

from common.responses import error, respond

idp = boto3.client("cognito-idp")


def handler(event, context):
    header = (event.get("headers") or {}).get("Authorization") or (event.get("headers") or {}).get("authorization", "")
    token = header.split(" ", 1)[-1].strip()
    try:
        idp.global_sign_out(AccessToken=token)
    except idp.exceptions.NotAuthorizedException:
        return error(401, "INVALID_TOKEN")
    return respond(200, {"status": "SIGNED_OUT"})
