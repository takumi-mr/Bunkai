"""CWE-22: a file in memory has no path."""
import io
import os

from flask import request, send_file


def bad_avatar():
    return send_file("avatars/" + request.args["user"] + ".png")


def good_in_memory():
    return send_file(io.BytesIO(request.args["text"].encode()), mimetype="text/plain")


def good_configured():
    with open(os.environ["BANNER_FILE"]) as f:
        return f.read()
