"""Synthetic case: FastMCP tools of the MCP Python SDK and of fastmcp. Never executed."""

import httpx
import requests
from fastmcp import FastMCP as StandaloneFastMCP
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("synthetic")
app = StandaloneFastMCP("synthetic-standalone")


def _download(address: str) -> bytes:
    return requests.get(address, timeout=10).content  # expect: mcp


@mcp.tool()
def read_page(url: str) -> str:
    return requests.get(url, timeout=10).text  # expect: mcp


@mcp.tool(name="download", description="Download a file")
def download(target: str) -> int:
    return len(_download(target))


@app.tool
async def probe(host: str) -> int:
    async with httpx.AsyncClient() as client:
        response = await client.get(f"http://{host}/health")  # expect: mcp
    return response.status_code


@mcp.tool()
def status() -> str:
    return requests.get("https://api.example.com/status", timeout=10).text  # no-alert


def not_a_tool(url: str) -> str:
    return requests.get(url, timeout=10).text  # no-alert
