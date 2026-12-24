"""CWE-601: a redirect that stays on the site."""
from flask import redirect, request, url_for


def bad_after_login():
    target = request.form.get("next") or url_for("index")
    return redirect(target)


def good_login_first():
    return redirect(url_for("login", next=request.full_path))


def good_same_page():
    return redirect(request.url)
