"""CWE-327: a broken cipher."""
from Crypto.Cipher import AES, DES


def bad_encrypt(key, data):
    return DES.new(key, DES.MODE_CBC).encrypt(data)


def good_encrypt(key, data):
    return AES.new(key, AES.MODE_GCM).encrypt_and_digest(data)
