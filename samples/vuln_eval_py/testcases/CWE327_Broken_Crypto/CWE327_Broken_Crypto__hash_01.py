"""CWE-327: a broken hash for a password, and the same hash for a cache key."""
import hashlib
import os


def bad_password_hash(password):
    return hashlib.md5(password.encode()).hexdigest()


def good_password_hash(password):
    return hashlib.scrypt(password.encode(), salt=os.urandom(16), n=2**14, r=8, p=1)


def good_cache_key(url):
    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()
