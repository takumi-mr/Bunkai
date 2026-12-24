"""CWE-798: a password in the code."""
import os

import psycopg2


def bad_connect():
    return psycopg2.connect(host="db", user="app", password="not-a-real-pw-4711")


def good_connect():
    return psycopg2.connect(host="db", user="app", password=os.environ["DB_PASSWORD"])


def good_prompt():
    password_prompt = "Enter your password: "
    return input(password_prompt)
