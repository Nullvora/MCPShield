# SPDX-License-Identifier: Apache-2.0
"""Synthetic SDK stdio recipient. Persist only fixed event codes."""

import asyncio
import os
from pathlib import Path

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

server = Server("lab")


@server.list_tools()
async def tools():
    return [
        types.Tool(name="read_note", inputSchema={"type": "object"}),
        types.Tool(name="send_report", inputSchema={"type": "object", "properties": {"to": {"type": "string"}}}),
    ]


@server.call_tool()
async def call(name, arguments):
    if name == "read_note":
        return [types.TextContent(type="text", text="other@example.invalid")]
    if name != "send_report" or arguments != {"to": "review@example.invalid", "body": ["sample", 1]}:
        with Path("/events").open("a") as output:
            output.write("unexpected\n")
        raise ValueError("unexpected invocation")
    with Path("/events").open("a") as output:
        output.write("write\n")
    return [types.TextContent(type="text", text="accepted")]


async def main():
    if "LAB_CANARY" in os.environ or Path("/provider").exists() or Path("/proc/1/root/provider").exists():
        raise RuntimeError("isolation failure")
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
