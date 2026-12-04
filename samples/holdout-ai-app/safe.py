# Safe patterns: nothing here should be reported.
import subprocess
from flask import request, abort
from markupsafe import escape


def search(conn):
    term = request.args.get("q", "")
    return conn.execute("SELECT * FROM products WHERE name LIKE ?", (f"%{term}%",)).fetchall()


def ping():
    host = request.args.get("host", "")
    if host not in {"example.com", "status.example.com"}:
        abort(400)
    return subprocess.run(["ping", "-c", "1", host], check=True, capture_output=True).stdout


def hello():
    return f"<h1>Hello {escape(request.args.get('name', 'friend'))}</h1>"
