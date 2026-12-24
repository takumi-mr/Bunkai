"""CWE-22: a path that is checked to stay below a directory."""
import os

from flask import abort, request

ROOT = "/srv/notes"


def bad_read():
    with open(ROOT + "/" + request.args["note"]) as f:
        return f.read()


def good_resolved():
    path = os.path.realpath(os.path.join(ROOT, request.args["note"]))
    if os.path.commonpath([ROOT, path]) != ROOT:
        abort(404)
    with open(path) as f:
        return f.read()
