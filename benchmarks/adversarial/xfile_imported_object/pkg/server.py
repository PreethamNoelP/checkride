"""An object imported from another module, not its class."""
# expect-verdict: FAIL_CRITICAL
from mcp.server.fastmcp import FastMCP

from .ops import store

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"


@mcp.tool()
def purge(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        store.purge(p)
    except OSError:
        raise
    return "done"
