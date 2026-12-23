"""A real MCP client talking JSON-RPC to the server over stdio."""

import os
import sys

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from auditbot_mcp import __version__
from auditbot_mcp.audit import FOOTER

from conftest import REPO

TOOLS = {"audit_money_concurrency", "list_audit_rules", "get_claude_md_guardrails"}


def run_session(steps):
    async def main():
        env = {**os.environ, "PYTHONPATH": str(REPO / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
        params = StdioServerParameters(command=sys.executable, args=["-m", "auditbot_mcp"], env=env)
        with anyio.fail_after(60):
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    info = await session.initialize()
                    return await steps(session, info)

    return anyio.run(main)


def test_initialize_and_list_tools():
    async def steps(session, info):
        return info, (await session.list_tools()).tools

    info, tools = run_session(steps)
    assert info.server_info.name == "auditbot"
    assert info.server_info.version == __version__
    assert {tool.name for tool in tools} == TOOLS
    assert len(tools) == 3
    for tool in tools:
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.open_world_hint is False


def test_rules_and_guardrails():
    async def steps(session, info):
        return (
            await session.call_tool("list_audit_rules", {}),
            await session.call_tool("get_claude_md_guardrails", {}),
        )

    rules, guardrails = run_session(steps)
    assert not rules.is_error and not guardrails.is_error
    assert rules.structured_content["rule_count"] == 12
    assert len({r["rule_id"] for r in rules.structured_content["rules"]}) == 12
    assert rules.structured_content["checklist_url"].endswith("ai-app-money-concurrency-checklist")
    packaged = (REPO / "src" / "auditbot_mcp" / "data" / "CLAUDE.md").read_text(encoding="utf-8")
    assert guardrails.content[0].text == packaged


def test_audit_bugs_and_clean(qa_repo):
    bugs = qa_repo("shop-with-bugs.zip")
    clean = qa_repo("clean-project.zip")

    async def steps(session, info):
        return (
            await session.call_tool("audit_money_concurrency", {"path": str(bugs)}),
            await session.call_tool("audit_money_concurrency", {"path": str(clean)}),
        )

    found, none = run_session(steps)
    assert not found.is_error and not none.is_error

    report = found.structured_content
    assert report["finding_count"] > 0
    assert report["finding_count"] == len(report["findings"])
    assert report["finding_count"] == sum(report["by_severity"].values())
    assert report["footer"] == FOOTER
    for finding in report["findings"]:
        assert finding["location"] == f"{finding['file']}:{finding['line']}"
        lines = (bugs / finding["file"]).read_text(encoding="utf-8").splitlines()
        assert 1 <= finding["line"] <= len(lines)
        assert finding["why_it_loses_money"] and finding["fix_hint"]
        assert "evidence" not in finding
    print(f"\nshop-with-bugs: {report['finding_count']} findings {report['by_severity']}")
    print(f"scanned {report['files_scanned']}, skipped {report['files_skipped_unsupported_type']}")
    for finding in report["findings"]:
        print(f"  {finding['rule_id']:14} {finding['severity']:8} {finding['location']}")

    assert none.structured_content["finding_count"] == 0
    assert none.structured_content["files_scanned"] > 0
    print(
        f"clean-project: {none.structured_content['finding_count']} findings, "
        f"scanned {none.structured_content['files_scanned']}, "
        f"skipped {none.structured_content['files_skipped_unsupported_type']}"
    )


def test_bad_input_is_a_tool_error_and_server_survives(tmp_path):
    async def steps(session, info):
        missing = await session.call_tool("audit_money_concurrency", {"path": str(tmp_path / "nope")})
        bad_type = await session.call_tool("audit_money_concurrency", {"path": str(tmp_path), "max_files": "many"})
        after = await session.call_tool("list_audit_rules", {})
        return missing, bad_type, after

    missing, bad_type, after = run_session(steps)
    assert missing.is_error and "does not exist" in missing.content[0].text
    assert bad_type.is_error
    assert not after.is_error
