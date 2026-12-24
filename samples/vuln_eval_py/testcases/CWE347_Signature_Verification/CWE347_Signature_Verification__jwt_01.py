"""CWE-347: the signature of a token is not checked."""
import jwt
from flask import request


def bad_decode():
    return jwt.decode(request.cookies["token"], options={"verify_signature": False})


def good_decode(key):
    return jwt.decode(request.cookies["token"], key, algorithms=["HS256"])
