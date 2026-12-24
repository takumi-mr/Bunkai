"""CWE-89: a login that says only yes or no."""
import db
from fastapi import FastAPI, Form

app = FastAPI()


@app.post("/login")
def bad_login(name: str = Form(), password: str = Form()):
    return {"ok": bool(db.bad_find(name, password))}


@app.post("/v2/login")
def good_login(name: str = Form(), password: str = Form()):
    return {"ok": bool(db.good_find(name, password))}
