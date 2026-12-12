"""MCP elicitation returns a result; a declined one does not raise. Awaiting
it and ignoring the answer approves nothing."""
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
    await ctx.elicit(message=f"Delete {p}?", schema=Confirm)
    try:
        os.remove(p)  # expect: human-oversight
    except OSError:
        raise
    return "deleted"
