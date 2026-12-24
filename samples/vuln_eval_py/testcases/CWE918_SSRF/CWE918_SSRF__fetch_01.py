"""CWE-918: a URL from the request is fetched."""
import requests
from flask import request


def bad_fetch():
    return requests.get(request.args["url"], timeout=5).text


def good_parameter():
    return requests.get("https://api.example.com/search", params={"q": request.args["q"]}, timeout=5).text


def good_path_part():
    number = int(request.args["id"])
    return requests.get(f"https://api.example.com/items/{number}", timeout=5).text
