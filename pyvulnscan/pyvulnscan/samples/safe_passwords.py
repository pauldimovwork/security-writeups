"""EXAMPLE FILE - safe version. A good scanner should report nothing here.

Passwords are hashed with PBKDF2, a slow algorithm made for passwords, and
every password gets its own random salt.
"""
import hashlib
import hmac
import os


def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
    return salt, digest


def check_password(password, salt, expected_digest):
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
    return hmac.compare_digest(digest, expected_digest)
