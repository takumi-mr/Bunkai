"""CWE-22: the same through pathlib."""
from pathlib import Path

from flask import request

ROOT = Path("/srv/pages")


def bad_page():
    return (ROOT / request.args["page"]).read_text()


def good_page():
    name = Path(request.args["page"]).name
    return (ROOT / name).read_text()
