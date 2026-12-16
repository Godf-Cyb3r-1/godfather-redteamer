---
name: self-evolve
description: Harness setup map for the Self-Evolve agent: architecture, files, commands, MCP/model config, UI, storage, and verification.
tags: self-evolve, harness, architecture, meta, setup
---

# Self-Evolve Harness Setup Map

This skill is the **preloaded map of RedLoop** for the Self-Evolve agent.
Use it first. Do not read every file in the repository: start from this map,
identify the components affected by the operator's prompt, and read only those
files plus their tests.

If you change the architecture, CLI, UI, tools, MCP/model setup, storage, or
Self-Evolve itself, update this file (`skills/self-evolve/SKILL.md`) so future
Self-Evolve runs stay accurate.

## 1. What RedLoop is right now

RedLoop is a stdlib-only Python agent harness for auto-authorized red-team work,
with a CLI, local Web UI, durable SQLite session/event store, typed tool
registry, subagents, world graph, coverage obligations, findings/evidence
stores, model-profile registry, and **Self-Evolve** (self-recovery/self-upgrade).

Current core design decisions:

- **Auto-authorized workspace (no scope gate).** The operator's request is the
  authorization. Scope gates are disabled (`auto_authorized: true` by default);
  prompts instruct the model NOT to ask for scope files, target lists,
  authorization, allowed actions, expiry, or permission confirmation. UI and
  CLI need only a task (targets are optional context); target nature is not a
  form selection — the model infers it from the task/message or the operator
  can state it manually in the task; the model does not ask for or validate
  scope/target-nature setup.
- **No built-in HTTP/browser/traffic/recon/active-probe target tools.** Those
  wrappers were intentionally removed. Target work goes through MCP servers or
  external CLI tools selected via the tool-enforcer MCP and run in Docker.
- **MCP bridge:** `mcp_list_tools` and `mcp_call` are the generic bridge to
  every configured MCP server (configured in `mcp.local.json`):
  - `cybersecurity-tool-enforcer` — `recommend_tool` → `check_installed` →
    `install_plan` → `install_tool(dry_run=false)` → `verify_install`
  - `playwright` / `chrome-devtools` — real Chrome (`~/.local/bin/...`)
  - `mitmproxy` — MITM Studio (`mitm_studio` tool/action API)
  - `payload-gen-helper`, `skills-picker`, `graphicle`, `aegis-scope`
  - optional disabled: `aegis-report`, `instabox-pool`, `surrealdb`
  - Bundled servers launch through `redloop/mcp_bundle/launcher.py`; see
    `redloop/mcp_bundle/README.md`.
- **Sandboxed CLI:** Security CLI tools run in Docker via
  `sandboxed_shell(backend="docker", image=...)` (workspace mounted at
  `/work`); bubblewrap/firejail are fallbacks. `instabox_shell` is for remote
  InstaBox. Local `shell` is for non-security local analysis.
- **Action narration:** every agent prompt includes `NARRATE BEFORE ACTING` and
  requires a 1–2 line narration before each tool call; `AgentLoop` stores it on `assistant/message` (falls back to
  `Next action: <tool>.` if empty) and prints it before executing tools. The
  Web UI renders narration cards (`narration`) with tool chips above collapsible
  tool-result cards (status, duration).
- **Self-Evolve is a separate agent:** role `evolver`, dedicated session
  (`kind="self-evolve"`), dedicated tool registry (unrestricted `evolve_*` tools
  + `skill`/`list_skills` + `finish`), dedicated internal Scope metadata
  (`self-evolve`), and this preloaded skill. It is not part of engagement role tool sets. It runs with a
  large recent context window (`context_mode="recent"`, 80 messages, 90k tokens,
  12k tool output cap) so it does not lose earlier reads and re-read files.
- **Certificate auth provisioning:** `redloop/certs.py` provisions PEM bundles
  under `<REDLOOP_HOME>/certs/<name>/` (`client-cert.pem`, `client-key.pem`,
  optional `ca.pem`/`key.pass`, mode 0600) via the Web UI TLS / Cert Auth upload
  panel, `redloop certs add|list|show|remove`, or config fields `client_cert` /
  `client_key` / `client_ca` / `client_key_password`. `runtime_bundle_for_config()`
  materializes a content-addressed runtime dir and injects `REDLOOP_CLIENT_CERT`,
  `REDLOOP_CLIENT_KEY`, `REDLOOP_CLIENT_CA`, `REDLOOP_CERT_DIR`,
  `REDLOOP_CLIENT_KEY_PASSWORD[_FILE]` into local shell, MCP server processes, and
  Docker `sandboxed_shell` (read-only mount at `/redloop-certs`); prompts include a
  `CERTIFICATE AUTH PROVISIONING` block. Never expose password values or key
  contents in prompts/evidence/reports.

## 2. Repository map (where to look)

Repository/harness root is the directory containing `redloop/`, `skills/`,
`tests/`, `mcp.local.json`, `README.md`, `ARCHITECTURE.md`.

```text
redloop/
  cli.py              CLI parser/commands: run, evolve, models, ui, scope, findings,
                      report, graph, coverage, context, plan, chain, sessions, mcp;
                      _registry(), _provider(), _apply_overrides(), cmd_run(), cmd_evolve(), cmd_models()
  config.py           Config dataclass, DEFAULTS, load_config(), load_mcp_config(), env overrides
  loop.py             AgentLoop: turn/step loop, provider calls/streaming, narration,
                      tool execution/events, planner batches, subagent hooks
  session.py          Session create/load/meta/messages/artifacts; engagement dir helper
  localstore.py       LocalStore SQLite DB: sessions, run_events, run_chat, run_inbox,
                      run_artifacts, ui_runs at REDLOOP_HOME/redloop.db
  events.py           EventLog wrapper around LocalStore events
  prompts.py          BASE prompt, ROLE_PROMPTS, DELEGATION_CONTRACT, build_system_prompt()
  jax_prompt.py       JAX_PREAMBLE prepended to every agent prompt
  nature.py           target_nature (real/intentionally_vuln/ctf) guidance
  roles.py            ROLE_TOOL_SETS + ROLE_DESCRIPTIONS for engagement roles
                      (lead, recon, analyst, exploit, validator, reporter)
  policy.py           Policy/approvals (currently unrestricted/unrestricted allow)
  scope.py            Auto-authorized workspace context metadata (checks unrestricted)
                      + legacy optional CLI scope inspector
  models.py           Model profile registry in REDLOOP_HOME/models.json,
                      purpose mappings (evolve), protected key files, resolve_evolve_config(),
                      build_provider(), test_profile()
  certs.py            Client-certificate PEM provisioning store, bundle validation,
                      runtime paths/env materialization, Docker mount contract,
                      CERTIFICATE AUTH PROVISIONING prompt block
  evolve.py           Self-Evolve engine: SelfEvolveAgent (separate agent),
                      snapshots/rollback, diagnostics, verification/repair loops,
                      EvolveRecorder, run_evolve(), prompt builder + skill preload
  tools/evolve.py     Unrestricted Self-Evolve tools (list/search/read/write/patch/delete/
                      run_command/diagnostics)
  llm.py              OpenAICompatProvider + MockProvider, ToolCall/LLMResponse, schemas
  tools/              base.py (ToolSpec/ToolContext/ToolResult), registry.py (schema validation,
                      execute/output cap), misc.py (finish), shell.py, sandbox.py,
                      mcp.py, reasoning.py (chain tools), workflow.py, lessons.py,
                      report.py, subagent.py, orchestration.py, planning.py, proof.py
  evidence.py         EvidenceStore + capture/list/read tools
  findings.py         FindingStore + finding tools
  report.py / report_export.py  Markdown/HTML/LaTeX report rendering
  workflow.py         WorkflowState (optional planning, no gates)
  lessons.py          LessonStore (SQLite lessons.db)
  world/              schema.py, graph.py (GraphStore), projector.py (GraphProjector),
                      entities.py (canonical node/edge IDs)
  context/            store.py (context DAG), compiler.py (recent + BM25 + graph slice + budget)
  coverage/           obligations.py (ObligationStore), properties.py, tools.py,
                      analyze.py, feedback.py (no-op after built-in probes removed)
  plan/               capabilities.py (PlannedAction, build_action returns None),
                      voi.py (score/AttemptLedger), planner.py, controller.py
  campaign.py         CampaignStore/CampaignOrchestrator + campaign tools
  orchestrator.py     MasterPlanner + health/capacity decisions
  exec/               scheduler.py, resources.py (SystemHealth/capacity), sandbox.py,
                      instabox.py, continuous.py
  integrations/knowledge.py  Optional automatic graphicle ingestion for findings/chains
  intake/openapi.py   OpenAPI parse/ingest helper library (no built-in tool)
  reason/             chains.py, executor.py (chain_execute requires explicit step_actions),
                      signals.py (blackboard signals), fsm.py
  webui.py            RunManager + EvolveManager + HTTP endpoints (/api/*) + UI serving
  ui_assets.py        Entire single-page HTML/CSS/JS string UI_HTML (settings, sessions,
                      narration/tool cards, Self-Evolve dialog, model profiles, snapshots)
  server.py / chat.py / intent.py / redact.py / targets.py / stealth.py / trace_cleanup.py
  mcp_client.py       Minimal stdio MCP client/MCPManager (shared per-server clients)
  mcp_bundle/         Bundled MCP launcher/fallbacks/servers/archives/README.md
skills/               Built-in skills; self-evolve/SKILL.md is this setup map
tests/                unittest suite (run with python3 -m unittest discover -s tests)
mcp.local.json        Configured MCP servers (OpenCode-equivalent browser/traffic/tool-enforcer)
README.md             User-facing docs (commands, setup, Self-Evolve, MCP, UI)
ARCHITECTURE.md       Architecture details and contracts
```

Key config/storage paths:

- Config: repo `redloop.json` (or `--config` / `REDLOOP_CONFIG`; `REDLOOP_HOME/config.json`).
- Home: `REDLOOP_HOME` or `~/.redloop`.
- `~/.redloop/redloop.db` — sessions/events/chat/inbox/artifacts/UI runs.
- `~/.redloop/lessons.db` — persistent lessons.
- `~/.redloop/models.json` — named model profiles + purpose mappings (`evolve`).
- `~/.redloop/keys/` — protected API key files (never store raw keys in `models.json`).
- `~/.redloop/evolve/snapshots/<run-id>/` — Self-Evolve pre-run snapshots, `meta.json`,
  `tree/`, and `external.jsonl` backups.
- `~/.redloop/evolve/runs/<run-id>/` — Self-Evolve run metadata/backups.
- `~/.redloop/engagements/<slug>-<hash8>/<session-id>/` — graph.db, coverage.db,
  findings.db, campaign.db, context.db, plan.db, signals.db, evidence/.

## 3. CLI and UI surfaces

Common commands:

```bash
python3 -m redloop.cli --help
python3 -m redloop.cli run --task "..." [--mode auto]   # no scope file required (auto-authorized)
python3 -m redloop.cli evolve "change ..." [--recover] [--profile configured|NAME]
python3 -m redloop.cli evolve --snapshots
python3 -m redloop.cli evolve --rollback last|<id>
python3 -m redloop.cli models list
python3 -m redloop.cli models add NAME --model MODEL --base-url URL --api-key-file PATH --map
python3 -m redloop.cli models test NAME
python3 -m redloop.cli models map configured
python3 -m redloop.cli certs add default --cert client.pem --key client.key [--ca ca.pem]
python3 -m redloop.cli certs list|show|remove
python3 -m redloop.cli run --cert-bundle default --task "..."
python3 -m redloop.cli ui --host 0.0.0.0 --port 8788
python3 -m redloop.cli mcp list|tools|call|doctor|smoke
```

Web UI endpoints in `webui.py`:

- `GET /` → `UI_HTML` from `ui_assets.py`
- `GET /api/defaults`, `/api/status`, `/api/chat`, `/api/sessions`, `/api/sessions/<id>/events`
- Cert provisioning: `GET /api/certs`, `POST /api/certs/provision`, `POST /api/certs/delete`
  (UI TLS / Cert Auth tab has PEM upload/provision/select/apply/remove controls)
- `POST /api/run`, `/api/stop`, `/api/provider/test`, `/api/ask`, `/api/ask/stream`, `/api/btw`
- Self-Evolve: `GET /api/models`, `POST /api/models`, `GET /api/evolve`,
  `POST /api/evolve/start`, `POST /api/evolve/stop`, `POST /api/evolve/rollback`
- UI has header **SE** button/rail card → Self-Evolve dialog with prompt/mode/model
  profile manager/live log/Recovery Snapshots; narration cards + tool cards.
- UI has no authentication; warning appears when binding non-loopback.
- Restart the UI process after Self-Evolve changes code.

Self-Evolve model selection: default uses configured main model unless
`models.json` maps `evolve` to a profile; `--profile configured` forces main
config; `--profile NAME` picks a saved profile; `--model/--base-url/--api-key-*`
override for one run; `models test` checks connectivity.

## 4. Self-Evolve agent contract

`redloop/evolve.py::SelfEvolveAgent` is the separate evolver agent:

- role `evolver`, dedicated internal Scope metadata (`self-evolve`), dedicated `Session` meta
  `kind="self-evolve"`, `evolve_skill="self-evolve"`;
- dedicated `ToolRegistry`: `build_evolve_tools(root, recorder)` +
  `build_misc_tools()` (finish) + `skill`/`list_skills`, with no engagement tools;
- system prompt = `JAX_PREAMBLE` + Self-Evolve instructions + preloaded
  `skills/self-evolve/SKILL.md` body + start diagnostics;
- unrestricted: all file paths (root-relative or absolute), write/patch/delete,
  and `evolve_run_command` host shell are allowed by design;
- each run takes a pre-run snapshot (unless `--no-snapshot`); tool edits back up
  originals; snapshot diff reports created/modified/deleted files;
- **Execution discipline (critical):** this skill is preloaded, so do NOT scan or
  re-read the whole repo or repeat reads/searches. Keep inspection to roughly 6–8
  targeted calls, then edit files immediately; `evolve_search` retries grep-style
  alternation (`a|b`) as regex when a literal search finds nothing. A run that
  only reads files fails. Call `finish` when done; if the loop exhausts steps
  without a successful `finish`, `run_evolve()` reports status `incomplete`
  instead of `completed`;
- `--recover` runs diagnostics (git state, compile check, full unittest suite);
- verification defaults to `python3 -m compileall -q redloop` and
  `python3 -m unittest discover -s tests`; failures feed back to the agent for
  up to `--verify-rounds` repair turns; custom `--verify-command` replaces defaults;
- results/meta are written to `evolve/runs/<run-id>/meta.json` and snapshot meta;
- `redloop evolve --rollback [last|id]` restores the tree and external edits.

## 5. Verification and change recipes

Always verify changes from the harness root:

```bash
python3 -m compileall -q redloop tests
python3 -m unittest discover -s tests
python3 -m redloop.cli --help
```

Useful focused commands:

```bash
python3 -m unittest tests.test_evolve -v
python3 -m unittest tests.test_webui -v
python3 -m unittest tests.test_loop -v
python3 -m redloop.cli mcp smoke --mcp-config mcp.local.json
```

Change recipes:

- **Add/change CLI command:** parser + `cmd_*` in `redloop/cli.py`; update
  behavior modules; add tests; update README/ARCHITECTURE.
- **Add/change harness tool:** `redloop/tools/<area>.py` returning `ToolSpec`;
  wire in `cli._registry()`; add to relevant `ROLE_TOOL_SETS` if engagement
  tool; add tests. Self-Evolve tools live in `redloop/tools/evolve.py` and are
  wired only in `SelfEvolveAgent`.
- **Change prompts/roles:** `redloop/prompts.py`, `redloop/roles.py`,
  `redloop/nature.py`, and `redloop/evolve.py` (Self-Evolve prompt). Keep
  narration requirement.
- **Change UI:** server endpoints in `redloop/webui.py`, HTML/CSS/JS in
  `redloop/ui_assets.py` (single `UI_HTML` raw string); update UI marker tests in
  `tests/test_webui.py` and `tests/test_evolve.py`; restart UI server.
- **Change MCP setup:** `mcp.local.json`, `redloop/mcp_client.py`,
  `redloop/tools/mcp.py`, availability report in `redloop/mcp_bundle/__init__.py`
  and `redloop/mcp_bundle/README.md`; test with `mcp smoke`/`tests/test_mcp_bundle.py`.
- **Change models/Self-Evolve mapping:** `redloop/models.py` + CLI/UI wiring +
  `tests/test_evolve.py`.
- **Change storage/sessions:** `redloop/session.py`, `redloop/localstore.py`,
  `redloop/events.py`, cleanup behavior in `trace_cleanup.py`; update tests.
- **Change Self-Evolve design:** update `redloop/evolve.py`,
  `redloop/tools/evolve.py`, CLI/UI, tests, README/ARCHITECTURE, and **this skill**.
- **Change target/tooling policy:** remember no built-in target wrappers;
  external CLI tools go through tool-enforcer MCP + `sandboxed_shell(backend="docker")`;
  browser/traffic via Playwright/Chrome DevTools/MITM Studio MCP servers.
- **Always:** prefer targeted `evolve_search`/`evolve_read_file` over scanning the
  whole repo; keep code consistent with existing style; update tests/docs/skill;
  run compile + unittest verification; call `finish` with changed files,
  verification results, and snapshot id.

## 6. Cautions

- Never commit or write secrets into repository files or `models.json`; use env
  vars or protected key files (`~/.redloop/keys/`).
- Do not delete required functionality when fixing tests; remove dead code and
  stale references only when the requested redesign replaces them.
- `Policy`, `mcp_scope`, and scope checks are intentionally unrestricted /
  auto-authorized in this build; do not reintroduce blocking gates, scope
  requests, or scope-related questions unless the operator asks.
- Snapshot excludes `.git`, caches, and `redloop/mcp_bundle/archives`; if you
  change excluded binary archive areas, know rollback will not restore them.
- Keep the UI readable and polished; preserve the narration card + tool card
  rendering and Self-Evolve panel when editing `ui_assets.py`.
