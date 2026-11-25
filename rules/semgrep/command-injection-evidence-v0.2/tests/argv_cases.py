"""Cases for the argv rules of command-injection-evidence-v0.2 (rule G8).

A function named constant_* holds one subprocess call whose every argument-list element both
rules report; a function named open_* holds one call with an element only the control rule
reports. Never executed: tests/check.py only parses and scans this file.
"""

import subprocess
import sys
from subprocess import run


def constant_literals():
    subprocess.run(["git", "describe", "--tags"], capture_output=True)


def constant_interpreter():
    subprocess.check_call([sys.executable, "-c", "import json"])


def constant_tuple():
    subprocess.Popen(("docker", "build", "-t", "image:latest", "."))


def constant_keyword_args():
    subprocess.check_output(args=["npm", "run", "build"], cwd="web")


def constant_adjacent_literals():
    subprocess.call(["echo", "a" "b", r"raw", b"bytes"])


def constant_imported_name():
    run(["git", "status"])


def open_parameter(tag):
    subprocess.run(["git", "tag", tag], check=True)


def open_fstring(version):
    subprocess.run(["echo", f"v{version}"])


def open_concatenation():
    subprocess.run(["echo", "c" + "d"])


def open_format(value):
    subprocess.run(["echo", "{}".format(value)])


def open_percent(value):
    subprocess.run(["echo", "%s" % value])


def open_plain_fstring():
    subprocess.run(["echo", f"plain"])


def open_starred(rest):
    subprocess.run(["git", *rest])


def open_name():
    program = "git"
    subprocess.run([program, "status"])
