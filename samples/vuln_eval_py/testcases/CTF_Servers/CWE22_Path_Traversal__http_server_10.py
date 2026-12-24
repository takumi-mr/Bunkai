"""CWE-22: a small file server."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

FILES = {"/": "index.html", "/style.css": "style.css"}


class BadHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = "public" + unquote(self.path)
        if not os.path.exists(path):
            self.send_error(404)
            return
        self.send_response(200)
        self.end_headers()
        with open(path, "rb") as f:
            self.wfile.write(f.read())


class GoodHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        name = FILES.get(self.path)
        if name is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.end_headers()
        with open("public/" + name, "rb") as f:
            self.wfile.write(f.read())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), BadHandler).serve_forever()
