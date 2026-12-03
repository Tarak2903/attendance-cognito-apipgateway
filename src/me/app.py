"""GET /me (protected) - echoes identity supplied by the Lambda authorizer."""
from common.responses import respond


def handler(event, context):
    ctx = (event.get("requestContext") or {}).get("authorizer") or {}
    return respond(200, {
        "sub": ctx.get("sub"),
        "username": ctx.get("username"),
        "groups": [g for g in (ctx.get("groups") or "").split(",") if g],
    })
