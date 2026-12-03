"""Async email worker: sends the OTP via Gmail SMTP.

Invoked asynchronously (InvocationType=Event) by the CreateAuthChallenge trigger, because Cognito
waits only ~5s for trigger Lambdas and a cold start + SMTP login can exceed that."""
from common import mailer


def handler(event, context):
    mailer.send_otp(event["to"], event["code"])
    return {"sent": True}
