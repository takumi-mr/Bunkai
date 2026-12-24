"""CWE-502: a note server that keeps the session of a user in a cookie."""
from flask import Flask, make_response, redirect, request
from sessions import bad_load, dump, good_load

app = Flask(__name__)


@app.route("/")
def bad_index():
    session = bad_load(request.cookies.get("session", ""))
    return {"notes": session.get("notes", [])}


@app.route("/v2")
def good_index():
    session = good_load(request.cookies.get("session", ""))
    return {"notes": session.get("notes", [])}


@app.route("/add", methods=["POST"])
def good_add():
    session = good_load(request.cookies.get("session", ""))
    session.setdefault("notes", []).append(request.form["note"])
    response = make_response(redirect("/"))
    response.set_cookie("session", dump(session))
    return response
