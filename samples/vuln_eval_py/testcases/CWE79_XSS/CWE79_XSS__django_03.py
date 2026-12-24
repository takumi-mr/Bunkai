"""CWE-79: a Django view."""
from django.http import HttpResponse, JsonResponse
from django.utils.html import escape
from django.utils.safestring import mark_safe


def bad_mark_safe(request):
    return {"title": mark_safe(request.GET["title"])}


def good_json(request):
    return JsonResponse({"title": request.GET["title"]})


def good_escaped(request):
    return HttpResponse("<h1>" + escape(request.GET["title"]) + "</h1>")
