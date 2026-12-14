"""Demo input with a deliberate command injection (CWE-78). Never run this file."""

import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping() -> str:
    host = request.args.get("host", "")
    # Vulnerable on purpose: the query parameter reaches a shell.
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/uptime")
def uptime() -> str:
    # A constant command, for comparison.
    return subprocess.run(["uptime"], capture_output=True, text=True, check=False).stdout
