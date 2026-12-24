"""CWE-918: the same through a session, and with a list of the hosts allowed."""
from urllib.parse import urlparse

import requests
from flask import abort, request


def bad_session():
    session = requests.Session()
    return session.get(request.args["url"], timeout=5).text


def good_allowed_host():
    url = request.args["url"]
    if urlparse(url).hostname not in {"api.example.com"}:
        abort(400)
    return requests.get(url, timeout=5).text
