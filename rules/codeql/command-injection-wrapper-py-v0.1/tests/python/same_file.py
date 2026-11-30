"""Synthetic extraction input. Never execute this module."""

import os
import subprocess


def run(cmd):
    local = cmd
    return os.system(local)


def exec_cmd(*args, **kwargs):
    return subprocess.run(*args, **kwargs)


def unrelated(value):
    print(value)
    return os.system("echo fixed")


def overwritten(cmd):
    cmd = "echo fixed"
    return os.system(cmd)


def keyword_only(*, cmd):
    return os.system(cmd)


def two_sinks(cmd, alternate):
    os.system(cmd)
    os.popen(alternate)


outside = input()
run(outside)  # expect: wrapper; function=run; sinks=system
run(cmd=outside)  # expect: wrapper; function=run; sinks=system
run("echo fixed")  # no-alert
run(123)  # no-alert
run(1.5)  # no-alert
run(2j)  # no-alert
run(-1)  # no-alert
run(b"echo fixed")  # no-alert
run("echo " + outside)  # expect: wrapper; function=run; sinks=system
run(f"echo {outside}")  # expect: wrapper; function=run; sinks=system
constant_name = "echo fixed"
run(constant_name)  # expect: wrapper; function=run; sinks=system
run(["echo", "fixed"])  # no-alert
run(**{"cmd": outside})  # no-alert
unrelated(outside)  # no-alert
overwritten(outside)  # no-alert
keyword_only(cmd=outside)  # expect: wrapper; function=keyword_only; sinks=system
keyword_only(cmd="echo fixed")  # no-alert
two_sinks(outside, outside)  # expect: wrapper; function=two_sinks; sinks=system,popen
two_sinks("echo fixed", outside)  # expect: wrapper; function=two_sinks; sinks=popen
two_sinks("echo fixed", "echo fixed")  # no-alert
exec_cmd(outside, shell=True)  # expect: wrapper; function=exec_cmd; sinks=run
exec_cmd("echo fixed", shell=True)  # no-alert
exec_cmd("echo fixed", outside)  # no-alert
exec_cmd(*[outside], shell=True)  # expect: wrapper; function=exec_cmd; sinks=run
exec_cmd(*["echo fixed"], shell=True)  # no-alert
exec_cmd(*(outside,), shell=True)  # expect: wrapper; function=exec_cmd; sinks=run
exec_cmd(*("echo fixed",), shell=True)  # no-alert


def forward(*args):
    return exec_cmd(*args)  # expect: wrapper; function=exec_cmd; sinks=run


forward(outside)  # no-alert


def nested_only(cmd):
    def inner():
        os.system(cmd)
    return inner()


nested_only(outside)  # no-alert


def with_default(cmd="echo fixed"):
    return os.system(cmd)


with_default()  # no-alert
with_default(outside)  # expect: wrapper; function=with_default; sinks=system

run(None)  # no-alert
run(True)  # no-alert
run(False)  # no-alert
run(("git", "status"))  # no-alert
run(["git", ["status", (None, True, False, -1)]])  # no-alert
run(["echo", outside])  # expect: wrapper; function=run; sinks=system
run(["echo", [outside]])  # expect: wrapper; function=run; sinks=system
run([])  # no-alert
run(())  # no-alert
