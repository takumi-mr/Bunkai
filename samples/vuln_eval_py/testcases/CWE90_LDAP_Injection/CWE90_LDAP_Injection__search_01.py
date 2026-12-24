"""CWE-90: a value in an LDAP filter."""
import ldap
from flask import request
from ldap.filter import escape_filter_chars


def bad_search():
    server = ldap.initialize("ldap://localhost")
    return server.search_s("ou=people", ldap.SCOPE_SUBTREE, "(uid=" + request.args["user"] + ")")


def good_escaped():
    server = ldap.initialize("ldap://localhost")
    user = escape_filter_chars(request.args["user"])
    return server.search_s("ou=people", ldap.SCOPE_SUBTREE, "(uid=" + user + ")")
