"""CWE-338: a token that can be predicted."""
import random
import secrets
import string


def bad_reset_token():
    token = "".join(random.choice(string.ascii_letters) for _ in range(32))
    return token


def good_reset_token():
    token = secrets.token_urlsafe(32)
    return token


def good_dice():
    roll = random.randint(1, 6)
    return roll
