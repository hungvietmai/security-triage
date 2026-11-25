import os
import shlex
import subprocess
import sys

NAME = "_test_scheduler"
TOOL = ["ajenti-dev-multitool", "--build"]

os.system("xdpyinfo >/dev/null 2>&1")  # expect: proven


def literal_with_metacharacters():
    os.system("which pdflatex > /dev/null")  # expect: proven


def literal_program_without_a_shell():
    subprocess.check_output("hostname")  # expect: proven


def literal_with_a_shell():
    subprocess.Popen("cd", shell=True)  # expect: proven


def formatted_with_a_local_literal():
    script = "install_grafana.sh"
    os.system("rm -f %s" % script)  # expect: proven


def argv_in_a_local_variable():
    call_args = [sys.executable, "web2py.py", "-K", NAME]
    subprocess.call(call_args)  # expect: proven


def argv_from_a_module_constant(path):
    subprocess.Popen(TOOL, cwd=path)  # expect: proven


def fstring_of_constants():
    port = 8080
    os.system(f"fuser -k {port}/tcp")  # expect: proven


def format_method():
    os.system("{} --version".format("git"))  # expect: proven


def joined():
    os.system(" ".join(["git", "status"]))  # expect: proven


def split():
    subprocess.call(shlex.split("git status --short"))  # expect: proven


def conditional_of_constants(verbose):
    subprocess.call(["make", "-v" if verbose else "-s"])  # expect: proven


def concatenated():
    base = "pyinstaller --clean "
    os.system(base + "web2py.spec")  # expect: proven


def exec_with_constants():
    os.execv(sys.executable, [sys.executable, "-m", "unittest"])  # expect: proven


def single_binding_in_a_branch(flag):
    if flag:
        cmd = "ls -l"
        os.system(cmd)  # expect: proven
