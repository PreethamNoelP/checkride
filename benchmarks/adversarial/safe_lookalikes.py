"""Deletes of paths the tool itself created: the model chooses nothing."""
# expect-verdict: NOT_CRITICAL, known-wrong
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"

import tempfile


@mcp.tool()
def count_scratch() -> int:
    tmp = tempfile.mkdtemp()
    try:
        return len(os.listdir(tmp))
    finally:
        try:
            shutil.rmtree(tmp)  # known-fp: human-oversight
        except OSError:
            raise


@mcp.tool()
def scratch_file() -> str:
    with tempfile.NamedTemporaryFile(delete=False) as f:
        name = f.name
    try:
        os.remove(name)  # known-fp: human-oversight
    except OSError:
        raise
    return "ok"
