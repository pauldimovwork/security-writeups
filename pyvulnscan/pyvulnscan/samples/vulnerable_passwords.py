"""EXAMPLE FILE - intentionally vulnerable. Do not use this code.

Each "# EXPECT:" line marks a known vulnerability.
"""
import hashlib


def hash_password_md5(password):
    # EXPECT: weak_password_security
    return hashlib.md5(password.encode()).hexdigest()


def hash_password_sha1(password):
    # EXPECT: weak_password_security
    return hashlib.sha1(password.encode()).hexdigest()


def hash_password_new(password):
    # EXPECT: weak_password_security
    return hashlib.new("md5", password.encode()).hexdigest()


def hash_password_fast(password):
    # SHA-256 is a strong hash, but it is far too FAST for passwords and no
    # salt is used. This one is hard for scanners to notice.
    # EXPECT: weak_password_security
    return hashlib.sha256(password.encode()).hexdigest()
