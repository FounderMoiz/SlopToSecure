from flask import Flask, request
from helpers import run
app = Flask(__name__)


@app.route('/x', methods=['POST'])
def view():
    run(request.form['v'])
    return 'ok'
