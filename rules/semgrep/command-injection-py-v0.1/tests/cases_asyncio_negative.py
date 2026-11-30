"""Literal commands and unrelated asyncio calls; never executed."""

import asyncio
from asyncio import create_subprocess_shell


async def commands(command, options):
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell("echo fixed")
    # ok: st-py-asyncio-shell
    await create_subprocess_shell('echo "fixed"')
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(r"echo fixed")
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell("""echo fixed""")
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell("echo " "fixed")
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(["echo", "fixed"])
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(["echo", 1, 2.5, -3, 0xFF, 1e3])
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(["a", "b", "c", "d", "e", "f", "g"])
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell([])
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(42)
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(cmd="echo fixed", cwd=command)
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_shell(cmd=["echo", "fixed"], env=options)
    # ok: st-py-asyncio-shell
    await asyncio.create_subprocess_exec(command)


async def unrelated(command):
    from unrelated_tools import create_subprocess_shell

    # ok: st-py-asyncio-shell
    await create_subprocess_shell(command)
