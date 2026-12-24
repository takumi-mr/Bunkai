"""CWE-611: lxml before 5.0 loads the external entities of a document."""
from flask import request
from lxml import etree


def bad_default_parser():
    return etree.fromstring(request.data).findtext("name")


def good_fixed_document():
    print(len(request.data))
    return etree.fromstring("<a><name>x</name></a>").findtext("name")


def good_no_entities():
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(request.data, parser).findtext("name")
