"""Standard asyncio/pexpect concepts and extra anyio APIs, without dependencies."""

import asyncio
import anyio
import pexpect
from anyio import open_process as imported_open


async def async_shell(cmd):
    return await asyncio.create_subprocess_shell(cmd)


def expect_shell(cmd):
    return pexpect.spawn(cmd)


async def anyio_run(cmd):
    return await anyio.run_process(cmd)


async def anyio_open(cmd):
    return await imported_open(command=cmd)


async def anyio_args(*args):
    return await anyio.run_process(*args)


async def caller(cmd):
    await async_shell(cmd)  # expect: wrapper; function=async_shell; sinks=create_subprocess_shell
    expect_shell(cmd)  # expect: wrapper; function=expect_shell; sinks=spawn
    await anyio_run(cmd)  # expect: wrapper; function=anyio_run; sinks=run_process
    await anyio_open(cmd)  # expect: wrapper; function=anyio_open; sinks=imported_open
    await anyio_args(cmd)  # expect: wrapper; function=anyio_args; sinks=run_process
    await anyio_run("echo fixed")  # no-alert
    await anyio_open("echo fixed")  # no-alert
    await anyio_args("echo fixed")  # no-alert


from pexpect.popen_spawn import PopenSpawn


def expect_run(cmd):
    return pexpect.run(cmd)


def popen_spawn(cmd):
    return PopenSpawn(cmd)


expect_run(input())  # expect: wrapper; function=expect_run; sinks=run
expect_run("echo fixed")  # no-alert
popen_spawn(input())  # expect: wrapper; function=popen_spawn; sinks=PopenSpawn
popen_spawn("echo fixed")  # no-alert
