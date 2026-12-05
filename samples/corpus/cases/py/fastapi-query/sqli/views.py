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
    cur.execute("SELECT * FROM t WHERE c = '" + v + "'")
    return 'ok'
