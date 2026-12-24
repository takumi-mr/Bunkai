"""CWE-338: the generator is in a helper with a name that says nothing."""
import random
import secrets


def bad_random_text(length):
    return "".join(random.choices("0123456789abcdef", k=length))


def bad_session():
    session_token = bad_random_text(32)
    return session_token


def good_session():
    session_token = secrets.token_hex(16)
    return session_token
