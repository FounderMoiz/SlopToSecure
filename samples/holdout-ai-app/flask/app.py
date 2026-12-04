import subprocess
from flask import Flask, request, redirect, render_template_string, send_file
import sqlite3

app = Flask(__name__)
app.secret_key = "dev-secret-key-123"


@app.route("/search")
def search():
    term = request.args.get("q", "")
    conn = sqlite3.connect("shop.db")
    rows = conn.execute("SELECT * FROM products WHERE name LIKE '%%%s%%'" % term).fetchall()
    return {"rows": rows}


@app.route("/hello")
def hello():
    name = request.args.get("name", "friend")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/go")
def go():
    return redirect(request.args.get("url"))


@app.route("/ping")
def ping():
    host = request.args.get("host")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/invoice/<path:filename>")
def invoice(filename):
    return send_file("invoices/" + filename)


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
