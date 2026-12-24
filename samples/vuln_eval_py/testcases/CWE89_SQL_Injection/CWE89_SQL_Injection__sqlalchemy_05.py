"""CWE-89: SQLAlchemy binds the values of a query that is built, not those of a text."""
from flask import request
from models import Item, session
from sqlalchemy import select, text


def bad_text():
    name = request.args["name"]
    return session.execute(text(f"SELECT * FROM items WHERE name = '{name}'")).all()


def good_built():
    query = select(Item).where(Item.name == request.args["name"])
    return session.execute(query.limit(10)).all()


def good_bound_text():
    query = text("SELECT * FROM items WHERE name = :name")
    return session.execute(query, {"name": request.args["name"]}).all()
