import json
import os


def _headers():
    return {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": os.environ.get("ALLOWED_ORIGIN", "*").strip("'"),
        "Cache-Control": "no-store",
    }


def respond(status, body):
    return {"statusCode": status, "headers": _headers(), "body": json.dumps(body)}


def error(status, code, message=None, **extra):
    return respond(status, {"error": code, "message": message or code, **extra})


def parse_body(event):
    try:
        body = json.loads(event.get("body") or "{}")
        return body if isinstance(body, dict) else {}
    except (TypeError, ValueError):
        return {}


def tokens(auth_result):
    return {
        "status": "AUTHENTICATED",
        "accessToken": auth_result["AccessToken"],
        "idToken": auth_result["IdToken"],
        "refreshToken": auth_result.get("RefreshToken"),
        "expiresIn": auth_result["ExpiresIn"],
        "tokenType": auth_result["TokenType"],
    }
