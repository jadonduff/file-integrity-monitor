import os
import sqlite3
import subprocess
from flask import Flask, request, render_template, redirect, make_response, g, jsonify
from markupsafe import Markup
from flask_file_explorer.file_explorer import file_explorer_bp
from flask_file_explorer.filters import register_filters

app = Flask(__name__)

app.config["FFE_BASE_DIRECTORY"] = "/app"

app.register_blueprint(file_explorer_bp, url_prefix="/file-explorer")
register_filters(app)

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/run", methods=['POST'])
def runhash():
    data = request.get_json()
    filepath = data.get('path')
    analyze = data.get('AnalyzeOpt')
    encrypt = data.get('EncryptionOpt')
    print(analyze, encrypt)
    # print(data)
    # name = request.args.get('name', '').strip()
    if filepath[0] == '/':
        filepath = filepath[1:]
    print(filepath)

    # subprocess.run(["ls", "-la"])
    # subprocess.run(["python", "hashcheck.py", filepath])

    result = subprocess.run(["ls", "-la"], capture_output=True, text=True)
    print(result.stdout)
    if ((not analyze) and (not encrypt)):
        real = subprocess.run(["python", "hashcheck.py", filepath], capture_output=True, text=True)
        print(real.stdout)
    elif ((analyze) and (not encrypt)):
        real = subprocess.run(["python", "hashcheck.py", filepath, "--analyze"], capture_output=True, text=True)
        print(real.stdout)
    elif ((not analyze) and (encrypt)):
        real = subprocess.run(["python", "hashcheck.py", filepath, "--detect-encryption"], capture_output=True, text=True)
        print(real.stdout)
    else:
        real = subprocess.run(["python", "hashcheck.py", filepath, "--analyze", "--detect-encryption"], capture_output=True, text=True)
        print(real.stdout)

    return jsonify({'fp':filepath, 'out': result.stdout, 'realout': real.stdout, 'data':data})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=6767, debug=True)