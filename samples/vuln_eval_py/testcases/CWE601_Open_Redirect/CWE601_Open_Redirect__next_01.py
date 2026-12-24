"""CWE-601: the page to go to after a login."""
from flask import redirect, request, url_for


def bad_next():
    return redirect(request.args.get("next", "/"))


def good_fixed():
    print(request.args.get("next"))
    return redirect(url_for("index"))


def good_local_only():
    target = request.args.get("next", "/")
    if not target.startswith("/") or target.startswith(("//", "/\\")):
        target = "/"
    return redirect(target)
