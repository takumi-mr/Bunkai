"""CWE-22: a file name from the request."""
import os

from flask import request, send_file
from werkzeug.utils import secure_filename

ROOT = "/srv/files"


def bad_download():
    return send_file(os.path.join(ROOT, request.args["name"]))


def good_secure_name():
    return send_file(os.path.join(ROOT, secure_filename(request.args["name"])))


def good_by_id():
    number = int(request.args["id"])
    return send_file(os.path.join(ROOT, "%d.pdf" % number))
