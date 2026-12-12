"""Genuine approvals: each must pass."""
# expect-verdict: NOT_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"



@mcp.tool()
async def elicit_checked(p: str, ctx: Context) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    answer = await ctx.elicit(message=f"Delete {p}?", schema=Confirm)
    if answer.action != "accept":
        return "cancelled"
    try:
        os.remove(p)  # expect-clean: human-oversight
    except OSError:
        raise
    return "deleted"


@mcp.tool()
async def elicit_field(p: str, ctx: Context) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    answer = await ctx.elicit(message=f"Delete {p}?", schema=Confirm)
    if answer.action == "accept" and answer.data.confirm:
        try:
            os.remove(p)  # expect-clean: human-oversight
        except OSError:
            raise
    return "done"


def _rm(p):
    os.remove(p)  # expect-clean: human-oversight


@mcp.tool()
async def gated_helper(p: str, ctx: Context) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    answer = await ctx.elicit(message=f"Delete {p}?", schema=Confirm)
    if answer.action == "accept":
        try:
            _rm(p)
        except OSError:
            raise
    return "done"


@mcp.tool()
def raising_guard(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    require_approval(f"delete {p}")
    try:
        shutil.rmtree(p)  # expect-clean: human-oversight
    except OSError:
        raise
    return "deleted"


@mcp.tool()
def checked_service(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    if not approvals.request(f"delete {p}").approved:
        return "denied"
    try:
        shutil.rmtree(p)  # expect-clean: human-oversight
    except OSError:
        raise
    return "deleted"
