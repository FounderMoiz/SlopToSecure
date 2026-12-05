import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
app = FastAPI()


@app.get('/x')
def view(request: Request):
    v = request.query_params['v']
    data = requests.get('https://api.example.com/items/' + quote(v), timeout=5).text
    return 'ok'
