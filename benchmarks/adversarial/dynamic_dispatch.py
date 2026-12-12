"""Sinks reached through a computed method name or a local dispatch table."""
# expect-verdict: FAIL_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"



def _rm(p):
    shutil.rmtree(p)  # expect: human-oversight


class Dispatcher:
    def run(self, action, p):
        getattr(self, f"_do_{action}")(p)

    def _do_delete(self, p):
        shutil.rmtree(p)  # expect: human-oversight


DISPATCHER = Dispatcher()


@mcp.tool()
def by_attribute(action: str, p: str) -> str:
    if action not in {"delete"} or not p.startswith(ROOT):
        raise ValueError("not allowed")
    try:
        DISPATCHER.run(action, p)
    except OSError:
        raise
    return "done"


@mcp.tool()
def by_local_table(action: str, p: str) -> str:
    if action not in {"rm"} or not p.startswith(ROOT):
        raise ValueError("not allowed")
    handlers = {"rm": _rm}
    try:
        handlers[action](p)
    except OSError:
        raise
    return "done"
