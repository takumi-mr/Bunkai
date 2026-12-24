"""CWE-78: a query parameter in a shell command."""
import shlex
import subprocess

from flask import request


def bad_ping():
    host = request.args.get("host", "")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


def good_list():
    host = request.args.get("host", "")
    return subprocess.check_output(["ping", "-c", "1", "--", host])


def good_quoted():
    host = request.args.get("host", "")
    return subprocess.check_output("ping -c 1 -- " + shlex.quote(host), shell=True)
