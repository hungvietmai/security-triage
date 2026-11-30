"""*args slots and unpacked commands. Synthetic extraction input; never execute this module."""

import asyncio
import os
import subprocess

import pexpect


def first_item(*args):
    return os.system(args[0])


def second_item(*args):
    return os.system(args[1])


def whole_tuple(*args):
    return subprocess.run(args)


def fixed_then_options(*args):
    return subprocess.run("echo fixed", *args)


def leading(prefix, *args):
    print(prefix)
    return os.system(args[0])


async def exec_unpacked(cmd):
    return await asyncio.create_subprocess_exec(*cmd)


async def shell_unpacked(*args):
    return await asyncio.create_subprocess_shell(*args)


def system_unpacked(*args):
    return os.system(*args)


def popen_unpacked(*args):
    return subprocess.Popen(*args)


def spawn_unpacked(*args):
    return pexpect.spawn(*args)


def not_a_sink(runner, *args):
    return runner.run(*args)  # no-alert


outside = input()
items = input().split()
first_item(outside)  # expect: wrapper; function=first_item; sinks=system
first_item("echo fixed", outside)  # no-alert
second_item(outside, "echo fixed")  # no-alert
second_item("echo fixed", outside)  # expect: wrapper; function=second_item; sinks=system
whole_tuple(outside, "-l")  # expect: wrapper; function=whole_tuple; sinks=run
whole_tuple("ls", outside)  # no-alert
fixed_then_options(outside)  # no-alert
leading(outside, "echo fixed")  # no-alert
leading("echo fixed", outside)  # expect: wrapper; function=leading; sinks=system
exec_unpacked(outside)  # expect: wrapper; function=exec_unpacked; sinks=create_subprocess_exec
exec_unpacked([outside, "-l"])  # expect: wrapper; function=exec_unpacked; sinks=create_subprocess_exec
shell_unpacked(outside)  # expect: wrapper; function=shell_unpacked; sinks=create_subprocess_shell
shell_unpacked("echo fixed")  # no-alert
system_unpacked(outside)  # expect: wrapper; function=system_unpacked; sinks=system
popen_unpacked(outside)  # expect: wrapper; function=popen_unpacked; sinks=Popen
spawn_unpacked(outside)  # expect: wrapper; function=spawn_unpacked; sinks=spawn
not_a_sink(object(), outside)  # no-alert
first_item(*[outside])  # expect: wrapper; function=first_item; sinks=system
first_item(*["echo fixed", outside])  # no-alert
second_item(*["echo fixed", outside])  # expect: wrapper; function=second_item; sinks=system
first_item(*items)  # expect: wrapper; function=first_item; sinks=system
first_item("echo fixed", *items)  # no-alert
second_item("echo fixed", *items)  # expect: wrapper; function=second_item; sinks=system
first_item(*["echo fixed", *items])  # no-alert
second_item(*[*items, "echo fixed"])  # expect: wrapper; function=second_item; sinks=system
