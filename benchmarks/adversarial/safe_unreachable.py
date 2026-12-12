"""Sinks no tool can reach are not agent risks."""
# expect-verdict: NOT_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"

import logging

log = logging.getLogger(__name__)


def _cleanup_build():
    shutil.rmtree("build")


@mcp.tool()
def ping() -> str:
    log.info("ping")
    return "pong"


if __name__ == "__main__":
    shutil.rmtree("dist")
