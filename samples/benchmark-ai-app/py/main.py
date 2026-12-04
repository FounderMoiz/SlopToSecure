import os
import pickle
import random
import hashlib
import sqlite3
import requests
import yaml
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from jinja2 import Template

app = FastAPI(debug=True)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])
db = sqlite3.connect("app.db")
REPORT_DIR = "/srv/reports"


@app.get("/items")
def items(request: Request):
    q = request.query_params.get("q", "")
    cur = db.cursor()
    query = "SELECT * FROM items WHERE name LIKE '%" + q + "%'"
    cur.execute(query)
    return cur.fetchall()


@app.get("/report")
def report(request: Request):
    name = request.query_params["name"]
    full = os.path.join(REPORT_DIR, name)
    return FileResponse(full)


@app.post("/render")
async def render(request: Request):
    data = await request.json()
    template = data["template"]
    return HTMLResponse(Template(template).render())


@app.post("/import")
async def import_data(request: Request):
    raw = await request.body()
    return {"rows": len(pickle.loads(raw))}


@app.post("/config")
async def config(request: Request):
    text = (await request.body()).decode()
    return yaml.load(text, Loader=yaml.Loader)


@app.get("/proxy")
def proxy(request: Request):
    target = request.query_params["url"]
    return requests.get(target, timeout=5).text


@app.post("/reset")
def reset_token():
    token = str(random.randint(100000, 999999))
    return {"token": token}


def hash_password(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()


from services import read_report, archive, safe_archive


@app.get("/reports/view")
def view_report(request: Request):
    return read_report(request.query_params["name"])


@app.post("/backup")
def backup(folder: str):
    archive(folder)
    safe_archive()
    return {"ok": True}
