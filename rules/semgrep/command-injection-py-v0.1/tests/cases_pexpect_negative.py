"""Literal commands and unrelated pexpect calls; never executed."""

import pexpect
import pexpect as px
from pexpect import spawn, run
from pexpect.popen_spawn import PopenSpawn


def commands(command, options):
    # ok: st-py-pexpect
    pexpect.spawn("echo fixed")
    # ok: st-py-pexpect
    px.spawn('echo fixed')
    # ok: st-py-pexpect
    spawn(r"echo fixed")
    # ok: st-py-pexpect
    run("""echo fixed""")
    # ok: st-py-pexpect
    pexpect.run("echo " "fixed")
    # ok: st-py-pexpect
    px.run(["echo", "fixed"])
    # ok: st-py-pexpect
    PopenSpawn("echo fixed")
    # ok: st-py-pexpect
    pexpect.popen_spawn.PopenSpawn(["echo", 1, 2.5, -3, 0xFF, 1e3])
    # ok: st-py-pexpect
    px.popen_spawn.PopenSpawn(["a", "b", "c", "d", "e", "f", "g"])
    # ok: st-py-pexpect
    pexpect.spawn([])
    # ok: st-py-pexpect
    pexpect.spawn(42)
    # ok: st-py-pexpect
    spawn(command="echo fixed", cwd=command)
    # ok: st-py-pexpect
    pexpect.run(timeout=10, command=["echo", "fixed"], events=options)
    # ok: st-py-pexpect
    PopenSpawn(cmd="echo fixed", cwd=command)
    # ok: st-py-pexpect
    pexpect.which(command)


def unrelated(command):
    from unrelated_tools import spawn, run, PopenSpawn

    # ok: st-py-pexpect
    spawn(command)
    # ok: st-py-pexpect
    run(command)
    # ok: st-py-pexpect
    PopenSpawn(command)


def literal_args(timeout):
    # ok: st-py-pexpect
    pexpect.spawn("/bin/sh", ["-c", "echo fixed"])
    # ok: st-py-pexpect
    pexpect.spawn("bash", args=["-c", "echo fixed", 1])
    # ok: st-py-pexpect
    spawn("ls", [], timeout=timeout)
    # ok: st-py-pexpect
    pexpect.spawn("ls", args=[])
