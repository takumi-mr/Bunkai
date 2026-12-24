"""CWE-489: the debugger of Flask runs code for anyone who reaches it."""
import subprocess

from flask import Flask

app = Flask(__name__)


def bad_run():
    app.run(debug=True)


def good_run():
    app.run(debug=False)


def good_other_run():
    subprocess.run(["make", "debug"], check=True)
