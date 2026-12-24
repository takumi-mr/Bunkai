"""The cookie of a session."""
import base64
import json
import pickle


def dump(session):
    return base64.b64encode(json.dumps(session).encode()).decode()


def bad_load(cookie):
    if not cookie:
        return {}
    return pickle.loads(base64.b64decode(cookie))


def good_load(cookie):
    if not cookie:
        return {}
    return json.loads(base64.b64decode(cookie))
