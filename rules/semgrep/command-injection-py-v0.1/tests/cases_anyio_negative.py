"""Literal commands and unrelated anyio calls; never executed."""

import anyio
from anyio import run_process, open_process


async def commands(command, options):
    # ok: st-py-anyio-process
    await anyio.run_process("echo fixed")
    # ok: st-py-anyio-process
    await anyio.open_process('echo "fixed"')
    # ok: st-py-anyio-process
    await run_process(r"echo fixed")
    # ok: st-py-anyio-process
    await open_process("""echo fixed""")
    # ok: st-py-anyio-process
    await anyio.run_process("echo " "fixed")
    # ok: st-py-anyio-process
    await anyio.open_process(["echo", "fixed"])
    # ok: st-py-anyio-process
    await run_process(["echo", 1, 2.5, -3, 0xFF, 1e3])
    # ok: st-py-anyio-process
    await open_process(["a", "b", "c", "d", "e", "f", "g"])
    # ok: st-py-anyio-process
    await anyio.run_process([])
    # ok: st-py-anyio-process
    await anyio.open_process(42)
    # ok: st-py-anyio-process
    await anyio.run_process(-3.5)
    # ok: st-py-anyio-process
    await anyio.open_process(3j)
    # ok: st-py-anyio-process
    await anyio.run_process(command="echo fixed", cwd=command)
    # ok: st-py-anyio-process
    await open_process(cwd=command, command=["echo", "fixed"], env=options)
    # ok: st-py-anyio-process
    await anyio.Path(command).read_text()


async def unrelated(command):
    from unrelated_tools import run_process, open_process

    # ok: st-py-anyio-process
    await run_process(command)
    # ok: st-py-anyio-process
    await open_process(command)
