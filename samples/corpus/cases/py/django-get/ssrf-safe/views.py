import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur
from django.shortcuts import redirect


def view(request):
    v = request.GET.get('v', '')
    data = requests.get('https://api.example.com/items/' + quote(v), timeout=5).text
    return 'ok'
