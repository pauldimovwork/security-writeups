"""EXAMPLE FILE - safe version. A good scanner should report nothing here.

Secrets are read from environment variables when the program runs, so
nothing sensitive is stored in the code.
"""
import os
import smtplib

DB_PASSWORD = os.environ.get("DB_PASSWORD")
AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID")
API_TOKEN = os.environ.get("API_TOKEN")


def send_report(message):
    server = smtplib.SMTP("mail.example.com", 587)
    server.login(os.environ["MAIL_USER"], os.environ["MAIL_PASSWORD"])
    server.sendmail("reports@example.com", "boss@example.com", message)
