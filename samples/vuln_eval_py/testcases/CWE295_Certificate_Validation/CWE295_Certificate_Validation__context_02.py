"""CWE-295: a TLS context with its checks turned off."""
import ssl
import urllib.request


def bad_context():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return urllib.request.urlopen("https://api.example.com/", context=context).read()


def good_context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.urlopen("https://api.example.com/", context=context).read()
