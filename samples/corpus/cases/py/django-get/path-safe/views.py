import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur
from django.shortcuts import redirect


def view(request):
    v = request.GET.get('v', '')
    data = open(os.path.join('/srv/files', os.path.basename(v))).read()
    return 'ok'
