"""CWE-89: a value formatted into the text of the query."""
import sqlite3

from flask import request


def bad_login():
    db = sqlite3.connect("users.db")
    name = request.form["name"]
    return db.execute(f"SELECT id FROM users WHERE name = '{name}'").fetchone()


def good_parameters():
    db = sqlite3.connect("users.db")
    name = request.form["name"]
    return db.execute("SELECT id FROM users WHERE name = ?", (name,)).fetchone()


def good_number():
    db = sqlite3.connect("users.db")
    number = int(request.form["id"])
    return db.execute(f"SELECT name FROM users WHERE id = {number}").fetchone()
