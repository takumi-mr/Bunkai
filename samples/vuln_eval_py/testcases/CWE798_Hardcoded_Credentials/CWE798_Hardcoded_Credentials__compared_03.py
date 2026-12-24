"""CWE-798: a login that knows the password."""
import hmac
import os


def bad_login(user, password):
    return user == "admin" and password == "letmein-example"


def good_login(user, password):
    return user == "admin" and hmac.compare_digest(password, os.environ["ADMIN_PASSWORD"])
