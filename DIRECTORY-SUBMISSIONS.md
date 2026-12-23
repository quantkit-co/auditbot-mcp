# Directory submissions (prepared, nothing submitted)

Submit only after `quantkit-co/auditbot-mcp` exists and is public. Use the brand account only. Facts below were checked in December 2026; re-check each page before submitting.

## Shared copy

- **Name:** AuditBot
- **Repository:** https://github.com/quantkit-co/auditbot-mcp
- **Homepage:** https://ai-app-audit.pages.dev
- **Contact:** records-tools@agentmail.to
- **License:** MIT
- **Short description:** Local read-only audit of Stripe, Supabase and Postgres code for money and concurrency bugs.
- **Long description:** AuditBot is a local MCP server with 12 deterministic rules for money and concurrency bugs: replayed Stripe webhooks, missing idempotency keys, overselling races, float money, missing row level security and IDOR queries. It returns file:line findings with fix hints. It reads files only, makes no network calls and needs no API key.
- **Keywords:** mcp, stripe, supabase, postgres, webhook, idempotency, race-condition, security, code-audit
- **Run command:** `uvx --from git+https://github.com/quantkit-co/auditbot-mcp auditbot-mcp`

## Glama

- **URL:** https://glama.ai/mcp/servers
- **Steps:** sign in, choose "Add Server", paste the repository URL. Then claim the listing with the GitHub account that owns the repository.
- **Fields:** repository URL, name, short description.
- **Cost:** listing is free. Do not buy the paid boost.

## Cursor Directory

- **URL:** https://cursor.directory/plugins/new (GitHub or Google sign-in)
- **Auto tab:** paste the repository URL. It reads `.mcp.json` at the repository root.
- **Manual tab:** name, short description, repository URL, homepage URL, keywords, and one component: the MCP server config from `.mcp.json`.
- **Note:** submissions get an automated security scan.

## Smithery

- **URL:** https://smithery.ai/docs/build/publish
- **Status:** no working submission route was confirmed. Smithery retired its proxy, API and CLI on 31 October 2026 and now describes a curated, verified registry. `smithery.yaml` in this repository is legacy.
- **Action:** check the page above; submit only if it offers a form or contact route. Use the shared copy.

## Official MCP Registry (optional, after PyPI)

- **File:** `server.json`
- **Order:** 1) publish `auditbot-mcp` 0.1.0 to PyPI (the README already carries the `mcp-name:` ownership line), 2) `mcp-publisher login github` as a member of `quantkit-co`, 3) `mcp-publisher publish`.
- **Blocker:** the registry only accepts a PyPI package that exists, so it cannot be listed from the GitHub URL alone.
