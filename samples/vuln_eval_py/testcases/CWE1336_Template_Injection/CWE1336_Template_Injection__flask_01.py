"""CWE-1336: a value in the text of a template."""
from flask import render_template_string, request


def bad_hello():
    return render_template_string("<h1>Hello " + request.args["name"] + "</h1>")


def good_hello():
    return render_template_string("<h1>Hello {{ name }}</h1>", name=request.args["name"])
