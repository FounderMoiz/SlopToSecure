import os, pickle, yaml, hashlib, subprocess
from flask import Flask, request, render_template_string
app = Flask(__name__)
SECRET_KEY = "dev-secret-key-123"

@app.route("/u")
def u():
    cursor.execute(f"SELECT * FROM users WHERE name = '{request.args['n']}'")
    os.system("ls " + request.args["d"])
    subprocess.call(request.args["c"], shell=True)
    data = pickle.loads(request.data)
    cfg = yaml.load(request.data)
    hashlib.md5(b"x")
    requests.get(request.args["url"], verify=False)
    return render_template_string(request.args["t"])

if __name__ == "__main__":
    app.run(debug=True)
