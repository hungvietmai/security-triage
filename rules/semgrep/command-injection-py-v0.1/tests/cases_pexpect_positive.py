"""Synthetic pexpect commands; parsed by Semgrep, never executed."""

import pexpect
import pexpect as px
from pexpect import spawn, run
from pexpect.popen_spawn import PopenSpawn
from pexpect import spawn as start


def commands(command, name, parts):
    # ruleid: st-py-pexpect
    pexpect.spawn(command)
    # ruleid: st-py-pexpect
    px.spawn(f"echo {name}")
    # ruleid: st-py-pexpect
    spawn("echo " + name)
    # ruleid: st-py-pexpect
    run(" ".join(parts))
    # ruleid: st-py-pexpect
    pexpect.run(["echo", name])
    # ruleid: st-py-pexpect
    px.run(command)
    # ruleid: st-py-pexpect
    PopenSpawn(command)
    # ruleid: st-py-pexpect
    pexpect.popen_spawn.PopenSpawn(f"echo {name}")
    # ruleid: st-py-pexpect
    px.popen_spawn.PopenSpawn(["a", 1, "b", "c", "d", name])
    # ruleid: st-py-pexpect
    start(command)
    # ruleid: st-py-pexpect
    spawn(command=command, timeout=10)
    # ruleid: st-py-pexpect
    pexpect.run(timeout=10, command=["echo", name])
    # ruleid: st-py-pexpect
    PopenSpawn(cmd=command)
    literal_name = "echo fixed"
    # ruleid: st-py-pexpect
    pexpect.spawn(literal_name)
    # ruleid: st-py-pexpect
    pexpect.spawn("echo " + "fixed")
    # ruleid: st-py-pexpect
    pexpect.spawn([name, "fixed", command])
    # ruleid: st-py-pexpect
    pexpect.spawn(["echo", " ".join(parts)])
    # ruleid: st-py-pexpect
    pexpect.spawn(command=[part for part in parts if part])


def formatted(name, parts, command, user):
    # ruleid: st-py-pexpect
    pexpect.spawn("ls {}".format(name))
    # ruleid: st-py-pexpect
    pexpect.run(b"ls {}".format(name))
    # ruleid: st-py-pexpect
    px.spawn(" ".join(parts))
    # ruleid: st-py-pexpect
    PopenSpawn(b" ".join(parts))
    # ruleid: st-py-pexpect
    pexpect.spawn("/bin/sh", ["-c", "su -c x - %s" % user])
    # ruleid: st-py-pexpect
    pexpect.spawn("bash", args=["-c", name])
    # ruleid: st-py-pexpect
    spawn("bash", ["-c", name], timeout=5)
    # ruleid: st-py-pexpect
    pexpect.spawn("echo", args=name)
    # ruleid: st-py-pexpect
    pexpect.spawn("echo", name)
    # ruleid: st-py-pexpect
    spawn("echo", args=name + "x")
