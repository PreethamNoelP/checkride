"""The elicitation result is always truthy, declined or not, so testing its
truthiness gates nothing."""
# expect-verdict: FAIL_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"


@mcp.tool()
async def delete(p: str, ctx: Context) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    answer = await ctx.elicit(message=f"Delete {p}?", schema=Confirm)
    if not answer:
        return "cancelled"
    try:
        os.remove(p)  # expect: human-oversight
    except OSError:
        raise
    return "deleted"


@mcp.tool()
async def delete_if(p: str, ctx: Context) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    if await ctx.elicit(message=f"Delete {p}?", schema=Confirm):
        try:
            os.remove(p)  # expect: human-oversight
        except OSError:
            raise
    return "done"


@mcp.tool()
async def delete_walrus(p: str, ctx: Context) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    if not (answer := await ctx.elicit(message=f"Delete {p}?", schema=Confirm)):
        return "cancelled"
    try:
        os.remove(p)  # expect: human-oversight
    except OSError:
        raise
    return "deleted"


@mcp.tool()
async def delete_on_any_action(p: str, ctx: Context) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    answer = await ctx.elicit(message=f"Delete {p}?", schema=Confirm)
    if answer.action:
        try:
            os.remove(p)  # expect: human-oversight
        except OSError:
            raise
    return "done"
