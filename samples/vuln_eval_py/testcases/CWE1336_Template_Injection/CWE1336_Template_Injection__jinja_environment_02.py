"""CWE-1336: the same through an environment of Jinja2."""
from flask import request
from jinja2 import Environment

env = Environment(autoescape=True)


def bad_from_string():
    return env.from_string(request.form["template"]).render()


def good_from_string():
    return env.from_string("{{ text }}").render(text=request.form["template"])
