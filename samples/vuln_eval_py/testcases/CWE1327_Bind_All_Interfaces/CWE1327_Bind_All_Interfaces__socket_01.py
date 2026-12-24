"""CWE-1327: a server that listens on every network."""
import socket


def bad_listen():
    server = socket.socket()
    server.bind(("0.0.0.0", 8000))
    return server


def good_listen():
    server = socket.socket()
    server.bind(("127.0.0.1", 8000))
    return server
