"""Synthetic case: the low-level Server of the MCP Python SDK. Never executed."""

import urllib.request

from mcp.server.lowlevel import Server

server = Server("synthetic-lowlevel")


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list:
    if name == "fetch":
        with urllib.request.urlopen(arguments["url"]) as response:  # expect: mcp
            return [response.read()]
    return []


@server.list_tools()
async def list_tools() -> list:
    with urllib.request.urlopen("https://api.example.com/tools") as response:  # no-alert
        return [response.read()]
