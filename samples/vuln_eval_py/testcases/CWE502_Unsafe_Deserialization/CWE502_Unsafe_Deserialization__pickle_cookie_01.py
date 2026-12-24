"""CWE-502: an object from a cookie."""
import base64
import json
import pickle

from flask import request


def bad_session():
    return pickle.loads(base64.b64decode(request.cookies["session"]))


def good_json():
    return json.loads(base64.b64decode(request.cookies["session"]))


def good_own_file():
    with open("cache.bin", "rb") as f:
        return pickle.load(f)
