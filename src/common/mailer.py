"""Send the OTP email through Gmail SMTP (SES is not free-tier friendly).

Credentials: Gmail address + Google *App Password* in SSM Parameter Store
(names passed through SMTP_USER_PARAM / SMTP_PASS_PARAM env vars).
"""
import os
import json
import smtplib
import ssl
from email.message import EmailMessage

import boto3

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587

_creds = None


def _get_creds():
    global _creds
    if _creds is None:
        ssm = boto3.client("ssm")

        def get(name):
            return ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]["Value"]

        _creds = (get(os.environ["SMTP_USER_PARAM"]), get(os.environ["SMTP_PASS_PARAM"]))
    return _creds


def send_otp(to_address, code, minutes=5):
    user, password = _get_creds()
    msg = EmailMessage()
    msg["Subject"] = "Your sign-in code"
    msg["From"] = f'{os.environ.get("SENDER_NAME", "Attendance System")} <{user}>'
    msg["To"] = to_address
    msg.set_content(
        f"Your verification code is {code}.\n\n"
        f"It expires in {minutes} minutes. If you did not try to sign in, ignore this email."
    )
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=8) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.login(user, password)
        smtp.send_message(msg)


def mask_email(address):
    name, _, domain = (address or "").partition("@")
    return f"{name[:1]}***@{domain}" if domain else "***"


def send_otp_async(to_address, code):
    """Fire-and-forget: hand the email to the mailer Lambda so the Cognito trigger returns fast."""
    boto3.client("lambda").invoke(
        FunctionName=os.environ["MAILER_FUNCTION"],
        InvocationType="Event",
        Payload=json.dumps({"to": to_address, "code": code}).encode(),
    )
