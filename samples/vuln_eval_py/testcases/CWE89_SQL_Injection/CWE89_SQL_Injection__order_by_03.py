"""CWE-89: a column name cannot be a parameter, so it has to come from a list."""
from django.db import connection


def bad_sorted(request):
    column = request.GET.get("sort", "name")
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM items ORDER BY " + column)
        return cursor.fetchall()


def good_sorted(request):
    columns = {"name": "name", "price": "price"}
    column = columns.get(request.GET.get("sort"), "name")
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM items ORDER BY " + column)
        return cursor.fetchall()
