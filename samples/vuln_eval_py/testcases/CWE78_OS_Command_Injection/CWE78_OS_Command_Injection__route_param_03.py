"""CWE-78: the value is a part of the URL that the framework passes as an argument."""
import os
import re

from flask import Flask, abort

app = Flask(__name__)


@app.route("/bad/<name>")
def bad_lookup(name):
    return os.popen("nslookup " + name).read()


@app.route("/good/<int:number>")
def good_converter(number):
    return os.popen("nslookup host%d" % number).read()


@app.route("/checked/<name>")
def good_checked(name):
    if not re.fullmatch(r"[a-z0-9.]+", name):
        abort(400)
    return os.popen("nslookup " + name).read()
