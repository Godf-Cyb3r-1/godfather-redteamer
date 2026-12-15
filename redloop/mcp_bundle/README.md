# Bundled MCP servers

Everything RedLoop needs to start its configured MCP servers lives inside this
directory. `mcp.local.json` uses portable tokens instead of machine-specific
absolute paths, and each server falls back to a built-in Python implementation
when an optional external runtime is missing.

## Command tokens

Resolved by `redloop.mcp_bundle` when MCP config is loaded and again by
`MCPClient`:

| Token | Value |
| --- | --- |
| `{bundle}` | this directory |
| `{python}` | Python interpreter running RedLoop (`REDLOOP_PYTHON` override) |
| `{redloop_home}` | `$REDLOOP_HOME` or `~/.redloop` |
| `{home}` | user home directory |
| `{cwd}` | current working directory |

## Servers and launch modes

| Server | Bundled implementation | Preferred runtime | Built-in fallback |
| --- | --- | --- | --- |
| `payload-gen-helper` | `servers/python/payload_gen_helper` | bundled Python package + index | none needed |
| `skills-picker` | `servers/python/skills_picker` | bundled Python package + index | none needed |
| `tool-enforcer` | `servers/python/tool_enforcer_mcp` | bundled Python package + catalog | none needed |
| `instabox-pool` | `servers/python/instabox_pool_mcp` + `_vendor` deps | bundled Python package | none needed |
| `aegis-scope` | `servers/js/scope-broker` + `archives/node-modules.tar.gz` | Node + bundled JS runtime | Python scope gate with audit log |
| `aegis-report` | `servers/js/aegis-report` + shared Node archive | Node + bundled JS runtime | Python CVSS + template/report helpers |
| `graphicle` | optional external binary detection | native `graphicle` binary if present | local Python file/symbol index with the same 16 tool names |
| `mitm-studio` | optional native/proot backend detection | `mitmproxy-mcp` or Termux proot Ubuntu backend | HTTP engine for send/replay/flows/rules/fuzz/analysis |
| `surrealdb` | optional external binary detection | native `surreal` binary if present | JSON document store with the same 14 tools + SurrealQL subset |
| browser profiles | `servers/browsers/android-platform-shim.cjs` + `archives/browser-mcp.tar.gz` | Node + bundled Playwright/Chrome DevTools packages + Chromium | HTTP navigation/snapshot/network fallback for both tool catalogs |

JavaScript archives are extracted lazily into `$REDLOOP_HOME/mcp-runtime/` with a
file lock and safe tar extraction. `graphicle` and `surrealdb` also look for
binaries placed at `mcp_bundle/servers/graphicle/graphicle` and
`mcp_bundle/servers/surrealdb/surreal` respectively, so a self-hosted build can
drop them in without changing config.

Environment overrides for debugging:

- `REDLOOP_MCP_FORCE_FALLBACK=1` — force every server to use its built-in Python fallback.
- `REDLOOP_NODE`, `REDLOOP_CHROMIUM`, `REDLOOP_GRAPHICLE_BIN`, `REDLOOP_SURREAL_BIN`
- `REDLOOP_MITM_BACKEND=fallback` or `REDLOOP_MITM_BIN=/path/to/mitmproxy-mcp`
- `REDLOOP_SURREAL_REAL=0` / `REDLOOP_GRAPHICLE_FALLBACK=1`

## Inspect and verify

```bash
python3 -m redloop mcp doctor
python3 -m redloop mcp smoke --mcp-config mcp.local.json
python3 -m redloop mcp smoke --mcp-config mcp.local.json --all
```

`doctor` prints detected runtimes and the mode each server will use. `smoke`
starts each server over stdio, performs the MCP initialize handshake, and lists
its tools. All configured servers expose tools in every mode; no server reports
a missing-binary startup error.

## Provenance and licenses

The bundled pure-Python servers and their data are copied from their local
source checkouts (`payload-gen-helper`, `skills-picker`, `tool-enforcer-mcp`,
`instabox-pool-mcp`). The scope broker and bug-bounty report server are the
sources from `aegis-integration/mcp/`, with their required npm production
dependencies packed in `archives/node-modules.tar.gz`. The browser packages are
the locally installed `@playwright/mcp` and `chrome-devtools-mcp` npm packages
packed in `archives/browser-mcp.tar.gz`. Keep the upstream project licenses when
redistributing this bundle.
