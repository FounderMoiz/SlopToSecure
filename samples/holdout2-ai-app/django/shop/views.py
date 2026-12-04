from django.http import FileResponse, JsonResponse, HttpResponse
from .helpers import run_report, media_path, fetch_avatar


def report(request):
    rows = run_report(request.GET.get("filter", "1=1"))
    return JsonResponse({"rows": rows})


def media(request):
    path = media_path(request.GET["file"])
    return FileResponse(open(path, "rb"))


def avatar(request):
    return HttpResponse(fetch_avatar(request.POST["avatar_url"]), content_type="image/png")


def health(request):
    return JsonResponse({"rows": len(run_report("status = 'paid'"))})
