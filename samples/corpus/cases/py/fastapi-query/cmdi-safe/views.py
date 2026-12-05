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
    subprocess.run(['ping', '-c', '1', v], check=True)
    return 'ok'
