"""CWE-94: the name of a plugin to import."""
import importlib
import sys

PLUGINS = ["csv", "json"]


def bad_plugin():
    return importlib.import_module(sys.argv[1])


def good_plugin():
    return importlib.import_module(PLUGINS[int(sys.argv[1])])
