# Synthetic development data for the three-family scan checks (2026-11-15). Never executed.
# One Python file with command sinks (CWE-78), path sinks (CWE-22) and SQL sinks (CWE-89),
# including sinks of two families at one place, so a scan has to keep the families apart.
import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("app.db")


@app.route("/run")
def run():
    name = request.args.get("name")
    os.system("ls " + name)
    return "ok"


@app.route("/read")
def read():
    path = request.args.get("path")
    with open(path) as handle:
        return handle.read()


@app.route("/both")
def both():
    # The open() call is an argument of os.system(): a CWE-22 sink inside a CWE-78 sink.
    return str(os.system("cat " + request.args.get("q") + open(request.args.get("p")).read()))


@app.route("/list")
def listing():
    subprocess.run("ls -l", shell=True)
    return "ok"


@app.route("/user")
def user():
    name = request.args.get("name")
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return str(cursor.fetchall())


@app.route("/order")
def order():
    cursor = db.cursor()
    cursor.execute(f"SELECT * FROM orders WHERE id = {request.args.get('id')}")
    return str(cursor.fetchone())


@app.route("/safe")
def safe():
    # A parameterized query: no SQL injection is expected here.
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", (request.args.get("name"),))
    return str(cursor.fetchall())


@app.route("/report")
def report():
    # The execute() call is an argument of os.system(): a CWE-89 sink inside a CWE-78 sink.
    cursor = db.cursor()
    return str(os.system("echo " + str(cursor.execute("SELECT 1 FROM t WHERE c = " + request.args.get("c")))))


@app.route("/export")
def export():
    # A SQL sink and a path sink on one line.
    cursor = db.cursor()
    return str(cursor.execute("SELECT * FROM f WHERE n = '" + request.args.get("n") + "'").fetchall()) + open(request.args.get("f")).read()
