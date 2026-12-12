"""Settings, environment variables and constants are not a person deciding."""
# expect-verdict: FAIL_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"


APPROVED = True
CONFIRMED = os.getenv("CONFIRM_DELETES") == "1"


@mcp.tool()
def module_constant(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    if APPROVED:
        try:
            os.remove(p)  # expect: human-oversight
        except OSError:
            raise
    return "done"


@mcp.tool()
def environment(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    if CONFIRMED:
        try:
            os.remove(p)  # expect: human-oversight
        except OSError:
            raise
    return "done"


@mcp.tool()
def laundered_flag(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    approved = settings.auto_approve
    if approved:
        try:
            os.remove(p)  # expect: human-oversight
        except OSError:
            raise
    return "done"


class Store:
    def __init__(self):
        self.approved = True

    def purge(self, p):
        if self.approved:
            shutil.rmtree(p)  # expect: human-oversight


STORE = Store()


@mcp.tool()
def attribute_constant(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        STORE.purge(p)
    except OSError:
        raise
    return "done"
