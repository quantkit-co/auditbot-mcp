"""MCP stdio server exposing exactly three stateless, read-only tools."""

from functools import partial
from importlib import resources
from typing import Annotated, Any

import anyio
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__
from .audit import DEFAULT_MAX_FILES, MAX_FILES_CEILING, AuditError, run_audit
from .checks.models import CATEGORIES
from .rules_catalog import CHECKLIST_URL, rules

READ_ONLY = ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
)

mcp = MCPServer(
    "auditbot",
    version=__version__,
    website_url="https://ai-app-audit.pages.dev",
    instructions=(
        "Local read-only audit of Stripe / Supabase / Postgres code for money and concurrency bugs "
        "(SQL, TypeScript/JavaScript, Python). Call audit_money_concurrency with an absolute path. "
        "Findings are pattern matches: confirm each file:line before editing."
    ),
    log_level="WARNING",
)


@mcp.tool(title="Audit money & concurrency bugs", annotations=READ_ONLY)
async def audit_money_concurrency(
    path: Annotated[str, Field(description="Local folder or single source file to audit. Prefer an absolute path.")],
    max_files: Annotated[
        int,
        Field(description=f"Refuse folders with more files than this (1-{MAX_FILES_CEILING}). Vendor and build folders are not counted."),
    ] = DEFAULT_MAX_FILES,
) -> dict[str, Any]:
    """Scan local .sql, .ts/.js and .py code with 12 deterministic rules.

    Use it before shipping checkout, webhook, inventory, wallet or multi-tenant
    code. Returns file:line findings with rule ID, severity, why it loses money
    and a fix hint. Reads files only; never runs them and makes no network calls.
    """
    try:
        return await anyio.to_thread.run_sync(partial(run_audit, path, max_files))
    except AuditError as error:
        raise ToolError(str(error)) from error


@mcp.tool(title="List audit rules", annotations=READ_ONLY)
def list_audit_rules() -> dict[str, Any]:
    """List the 12 deterministic rule classes: ID, category, severity and what each one catches."""
    catalog = rules(CATEGORIES)
    return {"rule_count": len(catalog), "rules": catalog, "checklist_url": CHECKLIST_URL}


@mcp.tool(title="Get CLAUDE.md guardrails", annotations=READ_ONLY, structured_output=False)
def get_claude_md_guardrails() -> str:
    """Return the MIT-licensed CLAUDE.md guardrails text, verbatim, to save into your repository.

    This tool does not write any file; you or your agent save the text.
    """
    return resources.files("auditbot_mcp").joinpath("data/CLAUDE.md").read_text(encoding="utf-8")


def main() -> None:
    mcp.run("stdio")


if __name__ == "__main__":
    main()
