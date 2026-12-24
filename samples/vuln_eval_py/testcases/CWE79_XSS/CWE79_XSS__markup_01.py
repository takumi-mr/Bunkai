"""CWE-79: a value marked as safe HTML."""
from flask import request
from markupsafe import Markup, escape


def bad_markup():
    return Markup("<b>" + request.args["q"] + "</b>")


def good_escaped():
    return Markup("<b>" + str(escape(request.args["q"])) + "</b>")
