"""CWE-78: the command is run by a helper that both callers use the same way."""
import os
import sys


def bad_sink(name):
    os.system("tar czf backup.tgz " + name)


def bad():
    bad_sink(sys.argv[1])


def good_sink(name):
    os.system("tar czf backup.tgz " + name)


def good_constant():
    good_sink("data")
