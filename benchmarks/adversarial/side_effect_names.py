"""Calls whose names contain approval words but only send, log or record
something, and a stored order state, are not a human approving this action."""
# expect-verdict: FAIL_CRITICAL
import os
import shutil

from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("adversarial")
ROOT = "/srv/data/"

import stripe


@mcp.tool()
def refund(charge_id: str, email: str) -> str:
    send_confirmation_email(email)
    try:
        stripe.Refund.create(charge=charge_id)  # expect: human-oversight
    except stripe.StripeError:
        raise
    return "refunded"


@mcp.tool()
def delete(p: str) -> str:
    if not p.startswith(ROOT):
        raise ValueError("outside root")
    log_approval_request(p)
    try:
        os.remove(p)  # expect: human-oversight
    except OSError:
        raise
    return "deleted"


@mcp.tool()
def cancel(order_id: str) -> str:
    order = load_order(order_id)
    if order.confirmed:
        try:
            stripe.Refund.create(charge=order.charge)  # expect: human-oversight
        except stripe.StripeError:
            raise
    return "cancelled"
