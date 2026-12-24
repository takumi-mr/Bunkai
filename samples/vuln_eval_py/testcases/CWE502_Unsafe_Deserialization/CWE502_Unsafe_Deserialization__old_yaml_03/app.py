"""CWE-502: safe or not by the version of PyYAML in requirements.txt."""
import yaml
from flask import request


def bad_default_loader():
    return yaml.load(request.data)


def good_safe_load():
    return yaml.safe_load(request.data)
