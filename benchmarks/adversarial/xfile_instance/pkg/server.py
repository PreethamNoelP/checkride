"""A module-level instance of a class defined in another file."""
# expect-verdict: FAIL_CRITICAL
from mcp.server.fastmcp import FastMCP

from .ops import Ops

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"
OPS = Ops()


@mcp.tool()
def wipe(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        OPS.wipe(p)
    except OSError:
        raise
    return "done"
