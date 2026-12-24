"""CWE-79: a Flask view sends what it returns as HTML."""
import html

from flask import Flask, request

app = Flask(__name__)


@app.route("/bad")
def bad_echo():
    return "<p>You searched for " + request.args["q"] + "</p>"


@app.route("/good")
def good_echo():
    return "<p>You searched for " + html.escape(request.args["q"]) + "</p>"
