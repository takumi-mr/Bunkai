"""CWE-295: the certificate of the server is not checked."""
import requests


def bad_verify_off():
    return requests.get("https://api.example.com/", verify=False, timeout=5).text


def good_default():
    return requests.get("https://api.example.com/", timeout=5).text


def good_own_authority():
    return requests.get("https://api.example.com/", verify="/etc/ssl/own.pem", timeout=5).text
