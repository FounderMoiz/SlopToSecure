import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur
from flask import Flask, request, redirect, render_template_string
app = Flask(__name__)


@app.route('/x', methods=['POST'])
def view():
    v = request.get_json()['v']
    data = requests.get('https://api.example.com/items/' + quote(v), timeout=5).text
    return 'ok'
