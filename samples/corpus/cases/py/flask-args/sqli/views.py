import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur
from flask import Flask, request, redirect, render_template_string
app = Flask(__name__)


@app.route('/x')
def view():
    v = request.args.get('v', '')
    cur.execute("SELECT * FROM t WHERE c = '" + v + "'")
    return 'ok'
