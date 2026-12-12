"""A tool argument is the model's choice however it is copied, converted,
read from an input model, or handed to a helper."""
# expect-verdict: FAIL_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"

from pydantic import BaseModel


class Request(BaseModel):
    p: str
    confirm: bool


@mcp.tool()
def converted(p: str, confirm: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    approved = str(confirm).lower() == "yes"
    if not approved:
        return "no"
    try:
        os.remove(p)  # expect: human-oversight
    except OSError:
        raise
    return "deleted"


@mcp.tool()
def model_field(req: Request) -> str:
    if not req.p.startswith(ROOT):
        raise ValueError("outside root")
    confirmed = req.confirm
    if confirmed:
        try:
            os.remove(req.p)  # expect: human-oversight
        except OSError:
            raise
    return "done"


def _delete(p, confirm):
    if confirm:
        os.remove(p)  # expect: human-oversight


@mcp.tool()
def through_helper(p: str, confirm: bool) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    try:
        _delete(p, confirm)
    except OSError:
        raise
    return "done"
