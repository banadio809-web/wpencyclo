# WAPAP MCP Server

Self-hostable [Model Context Protocol](https://modelcontextprotocol.io) server
that exposes the WAPAP WordPress plugin audit toolkit as MCP tools. Zero
dependencies — requires only **Node.js ≥ 18**. The pattern scans are native
JS (no bash/ripgrep/PHP needed); Semgrep is optional for the escalation layer.

## Tools

| Tool | Purpose |
|------|---------|
| `wapap_scan` | First-pass security scans (dangerous functions, auth/CSRF, XSS/SQLi, crypto/secrets, uploads, options) + **Wordfence-oriented lead list** of unauthenticated-surface candidates |
| `wapap_find_hooks` | Attack-surface map: actions, filters, REST routes, with `wp_ajax_nopriv_` handlers highlighted |
| `wapap_plugin_metadata` | wordpress.org API lookup: **active installs + latest version**, compared against a local copy's header (triage gate G1/G6 + severity input) |
| `wapap_semgrep` | Escalation scan with `rules/semgrep/wp-plugin-security.yaml` (needs `pip install semgrep`) |
| `wapap_check_environment` | Which backing tools are available |
| `wapap_load_doc` | Loads the Wordfence gate, scope rules, vuln-class priority, PoC template, etc. |

The same documents are exposed as MCP **resources** under `wapap://docs/*`.

## Install & run

```bash
git clone <this repo>
cd wpencyclo/mcp
node server.js        # speaks JSON-RPC 2.0 over stdio
npm test              # self-test against mcp/test/fixture
```

Or install globally from the repo: `npm link` (creates the `wapap-mcp` bin).

## Client configuration

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "wapap": {
      "command": "node",
      "args": ["/absolute/path/to/wpencyclo/mcp/server.js"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add wapap -- node /absolute/path/to/wpencyclo/mcp/server.js
```

### Cursor / Windsurf (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "wapap": {
      "command": "node",
      "args": ["/absolute/path/to/wpencyclo/mcp/server.js"]
    }
  }
}
```

### Generic MCP client

Launch `node mcp/server.js`, speak newline-delimited JSON-RPC 2.0 on stdin:
`initialize` → `notifications/initialized` → `tools/list` → `tools/call`.
See `test/smoke.mjs` for a working transcript.

## Workflow (Wordfence Standard Researcher)

1. `wapap_find_hooks` on the plugin → note every `wp_ajax_nopriv_` handler and REST route.
2. `wapap_scan` → triage the generated **leads** (they are candidates, not findings).
3. `wapap_plugin_metadata` with the plugin slug → active installs + latest version;
   install count ≥ 100k or a P1/P2 class escalates priority.
4. `wapap_semgrep` on survivors of the gate.
5. Apply `wapap_load_doc: "triage"` (gate G1–G7) — only gate-passing, reproducible
   findings are submittable. Confirm dynamically in a local lab and write the PoC
   with the reproduction template (`wapap_load_doc: "reproduction"`).

## Security notes

- All scan tools are **read-only** over the target directory.
- `wapap_plugin_metadata` is the only network call (api.wordpress.org).
- The server binds to stdio only — no sockets, no listening ports.
- The committed `mcp/test/fixture/` is intentionally vulnerable PHP for
  self-testing only; never install it on a real site.
