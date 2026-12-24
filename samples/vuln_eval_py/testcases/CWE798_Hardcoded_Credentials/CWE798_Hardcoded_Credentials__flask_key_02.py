"""CWE-798: the key that signs the sessions."""
import os

from flask import Flask


def bad_app():
    app = Flask(__name__)
    app.secret_key = "example-key-for-the-suite"
    return app


def bad_config():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "example-key-for-the-suite"
    return app


def good_app():
    app = Flask(__name__)
    app.secret_key = os.environ["SECRET_KEY"]
    return app
