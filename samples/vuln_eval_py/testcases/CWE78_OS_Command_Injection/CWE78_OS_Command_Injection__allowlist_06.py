"""CWE-78: a command chosen from outside, and one chosen from a fixed list."""
import os

COMMANDS = {"date": "date -u", "load": "uptime"}


def bad():
    os.system(input("command: "))


def good_table():
    command = COMMANDS.get(input("command: "))
    if command is not None:
        os.system(command)


def good_member():
    command = input("command: ")
    if command in ("date", "uptime"):
        os.system(command)
