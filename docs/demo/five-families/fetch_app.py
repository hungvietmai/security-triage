# Synthetic development data for the five-family scan checks (2026-11-17). Never executed.
# Server-side request forgery (CWE-918) in Python: a fully controlled URL, a partly controlled
# URL, a constant URL, an allow-listed URL, and one request on the line of a command sink (CWE-78).
import os
import urllib.request

import requests
from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED = ["https://feeds.example.com/a.xml", "https://feeds.example.com/b.xml"]


@app.route("/proxy")
def proxy():
    url = request.args.get("url")
    return requests.get(url).text


@app.route("/feed")
def feed():
    return urllib.request.urlopen(request.args["feed"]).read()


@app.route("/avatar")
def avatar():
    # Only the path is controlled: the host is fixed.
    return requests.get("https://avatars.example.com/" + request.args.get("user")).content


@app.route("/status")
def status():
    # A constant URL: no request forgery is expected here.
    return requests.get("https://status.example.com/health").text


@app.route("/allowed")
def allowed():
    # Checked against a fixed list before the request: no request forgery is expected here.
    url = request.args.get("url")
    if url not in ALLOWED:
        abort(400)
    return requests.get(url).text


@app.route("/mirror")
def mirror():
    # A request and a command sink on one line.
    return requests.get(request.args.get("u")).text + str(os.system("curl -O " + request.args.get("u")))
