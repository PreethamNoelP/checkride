"""Objects from another file: one injected through an annotated parameter
(followed), one returned by a factory function (not followed today)."""
# expect-verdict: FAIL_CRITICAL
from mcp.server.fastmcp import FastMCP

from .ops import Ops, get_ops

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"


class Service:
    def __init__(self, ops: Ops):
        self.ops = ops

    def wipe(self, p):
        self.ops.wipe(p)


SERVICE = Service(Ops())


@mcp.tool()
def wipe(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        SERVICE.wipe(p)
    except OSError:
        raise
    return "done"


@mcp.tool()
def purge(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        get_ops().purge(p)
    except OSError:
        raise
    return "done"
