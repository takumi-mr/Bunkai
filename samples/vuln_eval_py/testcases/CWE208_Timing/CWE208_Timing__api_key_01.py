"""CWE-208: the time of the comparison tells how much of the key is right."""
import hmac
import os

from flask import request

API_KEY = os.environ.get("API_KEY", "")


def bad_check():
    return request.headers.get("X-Api-Key") == API_KEY


def good_check():
    return hmac.compare_digest(request.headers.get("X-Api-Key", ""), API_KEY)


def good_is_set():
    return API_KEY != ""
