"""EXAMPLE FILE - intentionally vulnerable. Do not use this code.

All "secrets" below are made up. Each "# EXPECT:" line marks a known
vulnerability.
"""
import smtplib

# EXPECT: hardcoded_secret
DB_PASSWORD = "SuperSecret123!"


# EXPECT: hardcoded_secret
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


# EXPECT: hardcoded_secret
API_TOKEN = "d8e8fca2dc0f896fd7cb4cb0031ba249c7a1b3f5"


def send_report(message):
    server = smtplib.SMTP("mail.example.com", 587)
    # EXPECT: hardcoded_secret
    server.login("reports@example.com", password="Winter2026!mail")
    server.sendmail("reports@example.com", "boss@example.com", message)
