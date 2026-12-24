"""CWE-89: a query that is built in steps."""
import sqlite3

from flask import request


def bad_search():
    query = "SELECT * FROM items WHERE 1 = 1"
    if "color" in request.args:
        query += " AND color = '%s'" % request.args["color"]
    with sqlite3.connect("shop.db") as db:
        cursor = db.cursor()
        cursor.execute(query)
        return cursor.fetchall()


def good_search():
    query = "SELECT * FROM items WHERE 1 = 1"
    values = []
    if "color" in request.args:
        query += " AND color = ?"
        values.append(request.args["color"])
    with sqlite3.connect("shop.db") as db:
        cursor = db.cursor()
        cursor.execute(query, values)
        return cursor.fetchall()
