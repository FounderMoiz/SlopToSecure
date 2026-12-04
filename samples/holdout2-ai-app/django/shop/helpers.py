import os
import requests
from django.db import connection

MEDIA = "/srv/media"


def run_report(where_clause):
    with connection.cursor() as cur:
        cur.execute("SELECT * FROM orders WHERE " + where_clause)
        return cur.fetchall()


def media_path(name):
    return os.path.join(MEDIA, name)


def fetch_avatar(url):
    return requests.get(url, timeout=5).content
