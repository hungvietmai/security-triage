"""Synthetic anyio commands; parsed by Semgrep, never executed."""

import anyio
from anyio import run_process, open_process
from anyio import run_process as run


async def commands(command, name, parts):
    # ruleid: st-py-anyio-process
    await anyio.run_process(command)
    # ruleid: st-py-anyio-process
    await anyio.open_process(f"echo {name}")
    # ruleid: st-py-anyio-process
    await run_process("echo " + name)
    # ruleid: st-py-anyio-process
    await open_process(" ".join(parts))
    # ruleid: st-py-anyio-process
    await anyio.run_process(["echo", name])
    # ruleid: st-py-anyio-process
    await anyio.open_process([name, "--version", 1])
    # ruleid: st-py-anyio-process
    await run_process(["echo", 1, "a", "b", "c", name])
    # ruleid: st-py-anyio-process
    await open_process(["echo", f"{name}", command])
    # ruleid: st-py-anyio-process
    await run(command)
    # ruleid: st-py-anyio-process
    await anyio.run_process(command=command, cwd="/tmp")
    # ruleid: st-py-anyio-process
    await open_process(cwd="/tmp", command=["echo", name])
    literal_name = "echo fixed"
    # ruleid: st-py-anyio-process
    await anyio.run_process(literal_name)
    # ruleid: st-py-anyio-process
    await anyio.open_process("echo " + "fixed")
    # ruleid: st-py-anyio-process
    await anyio.run_process(["echo", 1 + 2])
    # ruleid: st-py-anyio-process
    await anyio.open_process(command=[part for part in parts])


async def aliased_module(command):
    import anyio as aio

    # ruleid: st-py-anyio-process
    await aio.open_process(command)


async def formatted(name, parts):
    # ruleid: st-py-anyio-process
    await anyio.run_process("ls {}".format(name))
    # ruleid: st-py-anyio-process
    await anyio.open_process(b"ls {}".format(name))
    # ruleid: st-py-anyio-process
    await run_process(" ".join(parts))
    # ruleid: st-py-anyio-process
    await anyio.open_process(b" ".join(parts))
