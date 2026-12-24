"""CWE-78: a menu on a socket."""
import socketserver
import subprocess


def bad_whois(domain):
    return subprocess.run("whois " + domain, shell=True, capture_output=True).stdout


def good_whois(domain):
    return subprocess.run(["whois", "--", domain], capture_output=True).stdout


class BadMenu(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"domain: ")
        domain = self.rfile.readline().decode().strip()
        self.wfile.write(bad_whois(domain))


class GoodMenu(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"domain: ")
        domain = self.rfile.readline().decode().strip()
        self.wfile.write(good_whois(domain))


if __name__ == "__main__":
    socketserver.TCPServer(("127.0.0.1", 4000), BadMenu).serve_forever()
