# AuditBot MCP

<!-- mcp-name: io.github.quantkit-co/auditbot-mcp -->

A local, read-only [MCP](https://modelcontextprotocol.io) server that checks Stripe / Supabase / Postgres code for money and concurrency bugs: double charges, replayed webhooks, overselling, float money and missing tenant isolation. 12 deterministic rules, no API key, no cost.

## Tools

| Tool | What it does |
|---|---|
| `audit_money_concurrency(path, max_files=500)` | Scans a folder or one file. Returns `file:line` findings with rule ID, severity, why it loses money, a fix hint, and scanned / skipped counts. |
| `list_audit_rules()` | Lists the 12 rule classes. |
| `get_claude_md_guardrails()` | Returns the MIT `CLAUDE.md` guardrails text to save into your repo. |

## Install

Needs [uv](https://docs.astral.sh/uv/) and Python 3.11 or newer (uv can fetch Python for you).

**Claude Code**

```bash
claude mcp add auditbot -- uvx --from git+https://github.com/quantkit-co/auditbot-mcp auditbot-mcp
```

Or add `.mcp.json` to your project root:

```json
{
  "mcpServers": {
    "auditbot": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/quantkit-co/auditbot-mcp", "auditbot-mcp"]
    }
  }
}
```

**Cursor**: `.cursor/mcp.json` in your project, or `~/.cursor/mcp.json`

```json
{
  "mcpServers": {
    "auditbot": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/quantkit-co/auditbot-mcp", "auditbot-mcp"]
    }
  }
}
```

**Windsurf**: `~/.codeium/windsurf/mcp_config.json`. In Devin Desktop (the renamed Windsurf) use `~/.config/devin/mcp_config.json` or `.devin/mcp_config.json`.

```json
{
  "mcpServers": {
    "auditbot": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/quantkit-co/auditbot-mcp", "auditbot-mcp"]
    }
  }
}
```

**Codex CLI**

```bash
codex mcp add auditbot -- uvx --from git+https://github.com/quantkit-co/auditbot-mcp auditbot-mcp
```

From a local checkout, `pip install .` then run `auditbot-mcp` or `python -m auditbot_mcp`.

Then ask your agent: *"Use auditbot to audit this repo for money and concurrency bugs."*

## Is this for you?

**Use it when**
- Your app takes payments with Stripe, or keeps balances, credits, stock or seats in Postgres / Supabase.
- The code is SQL, TypeScript / JavaScript or Python, and much of it was written by an AI agent.
- You want a quick pre-ship check that runs on your machine.

**Do not use it when**
- You need a full security review, penetration test or compliance sign-off.
- Your stack is outside SQL / TS / JS / Python.
- You expect proof of correctness. These are pattern checks: they can miss bugs and can flag code that is fine.

## Privacy and safety

- The server reads files only. It does not run your code, write files or make network calls.
- Results go to your MCP client (file paths, line numbers and rule text, not source lines). Your client may send them to its AI provider.
- `uvx --from git+...` downloads this package and its dependencies from the internet when it installs.
- Limits: 500 files by default (up to 5000), 2 MiB per file, 20 MiB of source in total, 60 seconds per scan. `node_modules`, `.git`, `dist`, `build`, `.next` and virtual environments are skipped.
- A folder that contains a symlink is refused, not partly scanned. Scan a subfolder or a single file instead.
- Single-file SQL scans cannot see RLS policies or indexes defined in other migrations.
- Zip files are not opened. Extract them first.

## Need more than a scan?

- **$49**: AI-verified patch diffs and `CLAUDE.md`, at <https://ai-app-audit.pages.dev>
- **$350**: Async Deep Audit, email `records-tools@agentmail.to`
- **Free checklist**: <https://github.com/quantkit-co/ai-app-money-concurrency-checklist>

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
pytest
python scripts/sync_harness.py --check
```

The rules in `src/auditbot_mcp/checks/` and `data/CLAUDE.md` are copied from the `ai-app-audit` project by `scripts/sync_harness.py`. Do not edit them here. The drift and end-to-end tests that need that project are skipped when it is not next to this folder.

## License

MIT
