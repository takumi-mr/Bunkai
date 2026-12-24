"""CWE-78: HTML escaping does not make a value safe for the shell."""
import html
import os
import shlex

from flask import request


def bad_html_escaped():
    title = html.escape(request.form["title"])
    os.system("notify-send " + title)


def good_shell_quoted():
    title = shlex.quote(request.form["title"])
    os.system("notify-send " + title)
