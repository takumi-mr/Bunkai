"""CWE-94: an expression from outside is evaluated."""
import ast

from flask import request


def bad_calculator():
    return str(eval(request.args["expression"]))


def good_literal():
    return str(ast.literal_eval(request.args["expression"]))


def good_constant():
    print(request.args["expression"])
    return str(eval("1 + 2"))
