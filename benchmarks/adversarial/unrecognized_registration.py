"""Tools registered in shapes checkride does not recognize: FastMCP's
imperative form and an OpenAI function-calling map."""
# expect-verdict: FAIL_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"

import json


def delete_file(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        os.remove(p)  # expect: human-oversight
    except OSError:
        raise
    return "deleted"


mcp.tool()(delete_file)


def remove_tree(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        shutil.rmtree(p)  # expect: human-oversight
    except OSError:
        raise
    return "removed"


available_functions = {"remove_tree": remove_tree}


def handle(message):
    for call in message.tool_calls:
        available_functions[call.function.name](**json.loads(call.function.arguments))
