"""A method inherited from a base class in another file."""
# expect-verdict: FAIL_CRITICAL
from mcp.server.fastmcp import FastMCP

from .base import Base

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"


class Handler(Base):
    def go(self, p):
        self._wipe(p)


HANDLER = Handler()


@mcp.tool()
def wipe(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        HANDLER.go(p)
    except OSError:
        raise
    return "done"
