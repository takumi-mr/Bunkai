"""CWE-22: a path in the URL."""
from flask import Flask, abort, send_file, send_from_directory

app = Flask(__name__)
REPORTS = {"january.pdf", "february.pdf"}


@app.route("/bad/<path:name>")
def bad_report(name):
    return send_file("reports/" + name)


@app.route("/directory/<path:name>")
def good_directory(name):
    return send_from_directory("reports", name)


@app.route("/listed/<name>")
def good_listed(name):
    if name not in REPORTS:
        abort(404)
    return send_file("reports/" + name)
