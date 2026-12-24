"""CWE-502: YAML that may build any object."""
import yaml
from flask import request


def bad_unsafe_loader():
    return yaml.load(request.data, Loader=yaml.UnsafeLoader)


def good_safe_load():
    return yaml.safe_load(request.data)


def good_safe_loader():
    return yaml.load(request.data, Loader=yaml.SafeLoader)
