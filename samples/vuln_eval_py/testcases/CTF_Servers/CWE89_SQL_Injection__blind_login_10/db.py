"""The accounts."""
import sqlite3


def connect():
    return sqlite3.connect("accounts.db")


def query(text, values=()):
    with connect() as db:
        return db.execute(text, values).fetchall()


def bad_find(name, password):
    text = "SELECT name FROM accounts WHERE name = '{}' AND password = '{}'"
    with connect() as db:
        return db.execute(text.format(name, password)).fetchall()


def good_find(name, password):
    return query("SELECT name FROM accounts WHERE name = ? AND password = ?", (name, password))
