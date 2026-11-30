"""Synthetic asyncio commands; parsed by Semgrep, never executed."""

import asyncio
from asyncio import create_subprocess_shell
from asyncio import create_subprocess_shell as shell


async def commands(command, name, parts):
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(command)
    # ruleid: st-py-asyncio-shell
    await create_subprocess_shell(f"echo {name}")
    # ruleid: st-py-asyncio-shell
    await shell("echo " + name)
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(" ".join(parts))
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(["echo", name])
    # ruleid: st-py-asyncio-shell
    await create_subprocess_shell([name, "--version", 1])
    # ruleid: st-py-asyncio-shell
    await shell(["echo", 1, "a", "b", "c", name])
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(cmd=command, cwd="/tmp")
    # ruleid: st-py-asyncio-shell
    await shell(cmd=["echo", name])
    literal_name = "echo fixed"
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(literal_name)
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell("echo " + "fixed")
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(["echo", f"{name}", command])
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(["echo", 1 + 2])
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell([part for part in parts])


async def aliased_module(command):
    import asyncio as aio

    # ruleid: st-py-asyncio-shell
    await aio.create_subprocess_shell(command)


async def formatted(name, parts):
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell("ls {}".format(name))
    # ruleid: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(b"ls {}".format(name))
    # ruleid: st-py-asyncio-shell
    await shell(" ".join(parts))
    # ruleid: st-py-asyncio-shell
    await create_subprocess_shell(b" ".join(parts))
