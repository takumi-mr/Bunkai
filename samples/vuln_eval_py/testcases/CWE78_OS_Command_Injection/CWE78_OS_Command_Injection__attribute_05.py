"""CWE-78: the value passes through an attribute of the object."""
import os
import sys


class BadJob:
    def __init__(self):
        self.command = "convert " + sys.argv[1]

    def run(self):
        os.system(self.command)


class GoodJob:
    def __init__(self):
        self.source = sys.argv[1]
        self.command = "convert input.png output.png"

    def run(self):
        print("converting", self.source)
        os.system(self.command)
