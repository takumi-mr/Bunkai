"""CWE-89: FastAPI checks the types of the parameters before the function runs."""
import sqlite3
from enum import Enum

from fastapi import Depends, FastAPI

app = FastAPI()


class Column(str, Enum):
    name = "name"
    price = "price"


def database():
    return sqlite3.connect("shop.db")


@app.get("/bad/{category}")
def bad_items(category: str, db=Depends(database)):
    return db.execute(f"SELECT * FROM items WHERE category = '{category}'").fetchall()


@app.get("/items/{number}")
def good_item(number: int, db=Depends(database)):
    return db.execute(f"SELECT * FROM items WHERE id = {number}").fetchone()


@app.get("/sorted")
def good_sorted(column: Column = Column.name, db=Depends(database)):
    return db.execute(f"SELECT * FROM items ORDER BY {column.value}").fetchall()
