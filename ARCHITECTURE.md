# RedLoop Architecture

This document explains how the harness is put together and why. It is written to be read before changing the loop, the policy, or the scope matcher.

## 1. Requirements

RedLoop is optimized for five requirements:

1. **Auto-authorized workspace.** The operator's request is the authorization. Scope gates are disabled (`auto_authorized: true` by default); the model is told not to ask for scope files, targets, authorization, expiry, or permission confirmation.
2. **Every action is auditable.** The model's messages, tool calls, policy decisions, and results are durable.
3. **Evidence is first-class.** A finding without a reproducible capture is a hypothesis, not a finding.
4. **The operator stays in control.** External security CLI tools are selected via the tool-enforcer MCP and executed inside Docker (`sandboxed_shell`) rather than installed ad hoc on the host.
5. **The harness is portable.** Python stdlib only; runs on Termux, a laptop, or a jump box.

Non-goals: OS-level sandboxing, a GUI, multi-tenant SaaS, and autonomous exploitation without a human.

## 2. Layers

```text
┌─────────────────────────────────────────────────────────────┐
│ CLI / future server                                         │
│  run · scope · findings · report · sessions · mcp           │
├─────────────────────────────────────────────────────────────┤
│ AgentLoop                                                    │
│  turn → step → model → policy → tool → result → next step   │
├───────────────┬──────────────────────┬──────────────────────┤
│ Prompt        │ Tool registry        │ Policy / approvals   │
│ role + scope  │ JSON Schema + handler│ allow / ask / deny   │
├───────────────┼──────────────────────┼──────────────────────┤
│ Run store     │ Findings store       │ Evidence store       │
│ SQLite events │ SQLite               │ JSON + SHA-256       │
├───────────────┴──────────────────────┴──────────────────────┤
│ Scope matcher + rate limiter                                │
│ domain · ip · cidr · url · ports · expiry · metadata guard  │
└─────────────────────────────────────────────────────────────┘
```

## 3. The loop

`AgentLoop.run(task)`:

```text
turn/start
  user/message (task)
  repeat until finish or budget:
    messages = system + project(session log)
    response = provider.complete(messages, tool schemas)
    assistant/message (content, tool_calls, usage)
    if no tool calls: turn/end (complete)
    for each tool call:
      tool/call
      spec = registry.get(name)
      decision = policy.evaluate(spec, args)
      allow -> registry.execute
      ask   -> approver -> allow or deny
      deny  -> error result
      tool/result
      if name == finish: turn/end (finished)
  turn/end (max_steps)
```

Why this shape:

- **One model request per step.** Easy to log, retry, and reason about.
- **Tool calls are sequential.** Deterministic audit order and simpler policy; concurrency can be added later behind a `concurrency_safe` flag.
- **`finish` is a tool.** The model can end cleanly with a summary, and the summary is logged like any other result.
- **The loop never trusts the provider.** Invalid tool JSON, unknown tools, and tool crashes become model-visible errors, not process crashes.

## 4. Event model

Every event has `seq`, `time`, `type`, `data`; the log is append-only JSONL.

| Event | Produced when | Key data |
|---|---|---|
| `session/start` | Session creation | task, role, model, scope hash, system prompt, cwd, parent |
| `turn/start` | A task begins | turn, task, role |
| `user/message` | Task or steering input | content, source |
| `assistant/message` | Model reply | content, tool_calls, usage, finish_reason, reasoning |
| `tool/call` | Before policy | call_id, name, arguments, step |
| `tool/result` | After execution | call_id, name, content, is_error, duration_ms, meta, evidence_id |
| `error` | Operational failure | message, phase, step |
| `turn/end` | Turn closes | turn, reason, steps |

Projection to model messages:

- `user/message` → `role: user`
- `assistant/message` with tool calls → `role: assistant` + OpenAI `tool_calls`
- `tool/result` → `role: tool` + `tool_call_id`
- Structural events (`turn/*`, `session/start`, `error`) do not enter history.

The system prompt is stored in `session/start` and in `session.json`, so a resume reproduces the exact prompt and role. The scope hash is stored beside it; a resume with a different scope is refused.

## 5. Scope algorithm

`Scope.check_url(url)`:

1. Parse the URL; require `http` or `https`; default ports 80/443.
2. Normalize the host (lowercase, strip brackets/trailing dot).
3. Refuse expired scopes.
4. Refuse metadata hosts and metadata IPs unless `allow_metadata_endpoints`.
5. Match every target:
   - `domain`: exact or `*.suffix` when `include_subdomains`.
   - `ip`: exact.
   - `cidr`: `ipaddress.ip_address(host) in network`.
   - `url`: host match, then path pattern match.
   - `ports`: if the target declares ports, the request port must be in the set.
6. If the URL resolved, refuse any metadata IP; refuse private IPs unless `allow_private_networks` or an explicit `ip`/`cidr` target matched.
7. A URL target is path-specific; a domain/ip/cidr target grants the whole host.

Scope gates are disabled in this auto-authorized build. `Scope.check_host` / `check_url` / `action_allowed` return allowed/unrestricted; `expired()` is false; `summary_lines()` emits an explicit AUTO-AUTHORIZED instruction telling the model not to ask for scope files, targets, authorization, allowed actions, expiry, or permission confirmation. The optional `redloop scope` CLI remains only as a legacy/context inspector, and no scope file or target-nature selection is required by CLI/UI. The built-in HTTP/recon target tools were removed; external MCP/CLI tools run via MCP servers, Docker sandboxing, and operator supervision.

## 6. Policy matrix

`Policy.evaluate()` and `Policy.require()` return `allow` / `unrestricted` for every tool in this build; the approval classes and CLI flags remain, but policy gates are intentionally disabled. The prompt carries the auto-authorization block (operator request is authorization; do not ask for scope setup), the tool-enforcer MCP for selecting/installing CLI tools, Docker sandboxing via `sandboxed_shell`, and human supervision. Child sessions inherit the lead's configuration; they never prompt the parent terminal for approvals.

## 7. Tool registry

A `ToolSpec` is:

```python
ToolSpec(
    name="mcp_call",
    description="...",
    parameters={"type": "object", ...},   # JSON Schema subset
    handler=fn,                            # (ToolContext, args) -> ToolResult
    action="mcp",
)
```

Registry responsibilities:

- Validate arguments against the schema (`required`, types, enums, nested objects/arrays, `additionalProperties: false`).
- Execute the handler; convert exceptions to model-visible errors and save the traceback as an artifact.
- Bound output to `tool_output_limit`; save the full text as an artifact and include the path.
- Never let a tool failure crash the loop.

Handlers receive a `ToolContext`: session, scope, config, registry, policy, provider, role, depth, engagement directory, approver.

## 7.1 World graph

The graph is a projection of the event log into SQLite, not a second source of truth. `GraphProjector` consumes tool results and writes canonical nodes and edges.

Canonical IDs:

```text
host:example.com
ip:203.0.113.10
service:example.com:443/tcp
endpoint:GET:example.com:/login
parameter:<sha256(endpoint|location|name)[:12]>
certificate:<sha256(serial|subject|issuer|notAfter)[:16]>
observation:http:<call-id>
evidence:<evidence-id>
finding:<finding-id>
session:<session-id>
engagement:<scope-hash[:16]>
```

Edges are unique by `(src, dst, type)`, so repeated observations merge props and provenance instead of duplicating. Every node and edge carries `confidence` and `provenance` (event sequence or `event:scope`).

Projection sources:

- `capture_evidence` / `read_evidence` → `EVIDENCE`
- `record_finding` / `update_finding` → `FINDING AFFECTS target` (creating host/service/endpoint nodes for URL targets), `FINDING SUPPORTED_BY EVIDENCE`
- `spawn_subagent` → `SESSION SPAWNED SESSION`
- `mcp_call` → `SESSION PRODUCED/USED_MCP OBSERVATION`
- `project_scope` / schema helper libraries may also add host/endpoint hints when used by integrators.

`graph rebuild --reset` replays every session whose `engagement_dir` matches the scope. This is deterministic because node IDs and edge uniqueness are canonical.

## 7.2 Coverage obligations

`ObligationStore` (SQLite, `coverage.db`) derives test obligations from graph nodes. A fingerprint of `(subject, property, canonical context)` makes generation idempotent.

Statuses: `open`, `running`, `covered`, `blocked`, `inconclusive`, `na`.

Property generation:

- `Endpoint` → `authz.object`, `http.method`, plus `data.exposure`/`cache.deception` for reads and `state.idempotency`/`race.condition`/`business.invariant` for writes.
- `authz.field`, `authz.function`, and `tenant.isolation` are only generated when identities are configured; without them they are untestable noise.
- Literal object-ID path variants are collapsed into one canonical endpoint family (`/profile/{id}`) before generating obligations.
- High-value paths (`admin`, `export`, `billing`, `invoice`, `invite`, `transfer`, `role`, ...) → `authz.function` when identities exist.
- `Parameter` → `input.injection`; body parameters also get `input.mass_assignment`.
- `Service` on 443/8443 → `transport.tls`.
- `Host` → `recon.coverage`.

After every tool result the loop:

1. projects the result into the graph (evidence, findings, subagent, MCP observation),
2. regenerates obligations from graph nodes,
3. injects a `user/message` with source `coverage` when new obligations appear, listing the top five.

Built-in probe coverage feedback was removed (`coverage/feedback.py` is a no-op). The model records outcomes explicitly with `update_obligation` / `coverage update` and evidence IDs, so the frontier remains actionable without a human re-prompting it.

Priority is a base value per property plus method/path/parameter weighting. Phase 2 replaces this heuristic with the VOI scorer.

## 7.2.1 Campaign control plane

`campaign.py` is the orchestrator the plain loop was missing.

- `CampaignStore` persists tasks in `<engagement>/campaign.db` with phase, role, objective, target, acceptance criteria, status, priority, parent, evidence, and result.
- `CampaignOrchestrator` seeds recon/surface tasks from the scope, turns surface-open coverage gaps into test tasks, creates validation tasks for findings, and creates the report task once tests and validations are final.
- Tasks carry phase labels `recon`, `surface`, `test`, `validate`, `report` for organization only. `phase()` returns a progress label (first phase with pending/running work), not a gate. `next_tasks()` returns open tasks across every phase in priority order; recon and test tasks can be selected and delegated together.
- There is no `gate` / `gate_tool` enforcement. Test/probe tools and any other tool are available at any time.
- `workflow.py` tracks optional workflow plans. `check_workflow()` always allows every tool; `workflow_plan` appends a `workflow/plan` event when the agent chooses to record one. Planner autonomy no longer waits for a recorded plan.
- `delegate(ctx, task_id)` calls `spawn_subagent` with the task objective, target, acceptance criteria, and delegation contract. It records the child session, status, evidence IDs, and findings; non-info findings create validation tasks. `finish` is not gated by campaign completion.
- `control_note()` is injected into every lead prompt. In `planner` autonomy, `next_batch()` returns `campaign_delegate` actions; in `hybrid`, the note tells the lead to delegate.
- `ContinuousRunner` uses `campaign.continuation_prompt()`, includes phase/task counts in cycle events, counts campaign task progress toward the no-progress detector, and stops `campaign_complete`.

The top-level UI role defaults to `lead`; specialists (`recon`, `analyst`, `exploit`, `validator`, `reporter`) are delegated children. Recon's role tool set is mapping-only, so a recon child cannot run probes. The reporter child gets `write_report` (`tools/report.py`), which wraps `report_export.export_report`.

## 7.2.1.1 Master orchestration and resource health

`orchestrator.py` holds `MasterPlanner`, which decides one move per step: `execute` (explicit high-VOI tool actions when supplied), `delegate` (next campaign tasks), `plan` (no executable action), `wait` (resource saturation), or `finish` (campaign/coverage complete). With no built-in probe capabilities registered, planner decisions normally defer work to the agent or delegate campaign tasks. Its decision includes live `capacity` from `exec/resources.py`; delegation and execute plans are capped by `capacity.workers`. `master.record()` appends a `master/plan` event. Tools `health_check` and `master_plan` (`tools/orchestration.py`) expose the same state to hybrid/LLM agents.

`exec/resources.py` samples CPU count/load per core, available memory from `/proc/meminfo`, disk free, and active workers. `WorkerCapacity` is computed from those metrics (healthy/guarded/throttled/critical/saturated) and `reserve()`/`release()` provide an atomic active-worker budget shared by Scheduler and subagent workers. `config.max_parallel_workers`, `min_free_memory_mb`, and `min_free_disk_mb` bound capacity.

`exec/scheduler.py` submits actions in waves: before each wave it recomputes capacity with current in-flight futures plus other active workers. If no slots remain, unsubmitted actions return `resource_deferred` errors instead of launching. `spawn_workers` (`tools/subagent.py::_run_in_waves`) uses the same reserved budget; waves shrink as health drops, and tasks beyond capacity are returned in `deferred`. `CampaignOrchestrator.delegate_many()` runs multiple tasks through `spawn_workers` and maps ordered worker results back to campaign tasks; deferred tasks return to `pending`. In `autonomy=planner`, `AgentLoop` runs `master.plan()` each step and executes its decision through `_run_plan_batch`.

MCP sessions are shared: `MCPManager` keeps one lock-protected `MCPClient` per server, and `MCPClient.start` is serialized so concurrent workers reuse the existing process/session. Client call/error counters and running PIDs are exposed by `MCPManager.stats()` and `health_check`.

## 7.2.1.2 Stealth / low-observability mode

`config.stealth_mode` (Settings → Permissions toggle, `--stealth` CLI flag, beta) enables `stealth.StealthProfile`. `AgentLoop` creates one profile per run and puts it on `ToolContext.stealth`; child agents share the parent profile. In `cmd_run`, stealth mode sets `SystemHealth.hard_limit` and `Scheduler.max_workers` to 1, so master planning, worker waves, and campaign delegations serialize to one active worker. With the built-in HTTP/recon tools removed, the old automatic jittered pacing and browser-header rewrite no longer intercept tool traffic; external MCP servers and Dockerized CLI tools should be paced and configured appropriately by the agent. Scope and rate-limit semantics remain modeled in the scope object.

## 7.2.1.3 Local trace cleanup

`trace_cleanup.py` implements opt-in cleanup of RedLoop's own local traces (`config.cleanup_traces`, Settings → Permissions toggle, `--cleanup-traces` / `--no-cleanup-traces`; default off). After a run finishes, `cmd_run` calls `maybe_cleanup_traces(cfg, session, run_dir, run_id=...)`; it fires only when `FindingStore.list(status="confirmed")` contains at least one non-info finding. `cleanup_session_traces` deletes the selected session's event/chat/inbox/artifact rows from the local SQLite run store (`REDLOOP_HOME/redloop.db`) and clears the current UI run's stored log. The session metadata row, findings, evidence, reports, and target-side logs are preserved; any legacy `run.log` cleanup is confined to `REDLOOP_HOME/ui-runs`.

## 7.2.1.4 Target trace and log cleanup

`config.cleanup_target_traces` (Settings → Permissions toggle **Remove target traces and logs after confirmed finding**, CLI `--cleanup-target-traces` / `--no-cleanup-target-traces`; default off) injects a cleanup guidance block into the system prompt and does not register a dedicated cleanup tool. The agent chooses target-specific cleanup actions intelligently using existing tools: configured MCP browser/traffic servers for application/admin log-clearing endpoints or uploaded artifacts, and tool-enforcer-selected CLI tools inside `sandboxed_shell` (Docker) for target-side log truncation, temp files, webshells, or test accounts. The agent inspects first, adapts to the target, and verifies cleanup before finishing.

## 7.2.2 Lessons and host hygiene

`lessons.py` persists operator feedback, tool-failure patterns, and delegation QA gaps in `<REDLOOP_HOME>/lessons.db`. Defaults cover host normalization, in-scope/corp confirmation, argument types, and tool hygiene. `AgentLoop` injects `[LEARNED LESSONS]` with IDs at every run; `workflow_plan` optionally records cited lesson IDs in the `workflow/plan` event. Tool errors are observed automatically; `record_lesson`/`list_lessons` and the UI `/learn <lesson>` command provide explicit feedback.

`targets.py` owns hostname hygiene helpers: `normalize_host` rejects mailboxes and malformed names; `normalize_hosts` dedupes, rejects MX-only/MX-like entries, and scope-checks; `resolve_hosts` marks candidates resolved, unresolved with a reason, or deferred past `max_hosts`. The removed recon tools no longer wrap these helpers; external tools selected through the tool-enforcer MCP are expected to apply the same hygiene before probing. The chat dossier filters mailbox/MX entries from graph and evidence assets. In-scope internal/corp-looking hosts are retained for resolution, never silently skipped.

## 7.3 Context compiler: DAG + RAG

`ContextCompiler` runs before every model step and returns a `ContextBundle`.

Algorithm:

1. Project `Session.messages()` and take the last N messages. Drop a leading `tool` message so the provider never sees a result without its assistant call.
2. Build a BM25 index over:
   - historical message events (excluding the recent window),
   - graph nodes (type, key, props),
   - open coverage obligations.
3. Query with `objective + last user message + top obligation properties/subjects`.
4. Select top retrieval hits, a one-hop graph slice around the current obligation subjects, and the highest-priority open obligations.
5. Build one context note containing prior observations, graph facts, and the coverage frontier.
6. Reserve tokens for the system prompt and tool schemas. Cap the note; trim the oldest recent messages; finally truncate content.
7. Persist source nodes and a `bundle_note` summary with `SUMMARIZES` edges, then save the exact message list in `context_bundles`.

Modes: `dag_rag` (default), `recent`, `full`. The compiler never mutates the event log; it is a read-only projection with an audit record.

Why hybrid: BM25 gives recall over old evidence without embeddings or a server; the provenance DAG keeps the bundle explainable and deduplicable; the graph slice supplies the current attack surface; the budget makes long runs possible. Retrieval is not the reasoner — it only decides what enters working memory.

## 7.4 External tool sourcing (MCP + sandbox)

RedLoop ships no built-in crawl, JS analysis, API discovery, DNS, TLS, port, or HTTP wrappers. The agent sources tools at runtime:

1. Ask the `cybersecurity-tool-enforcer` MCP (`recommend_tool` / `search_tools` / `get_tool` / `compare_tools`) for the correct tool.
2. `check_installed` → `install_plan` → `install_tool(dry_run=false)` → `verify_install`.
3. Run verified CLI tools inside Docker with `sandboxed_shell(backend="docker", image=..., timeout=...)`; the workspace is mounted at `/work`.
4. Use the OpenCode-equivalent MCP servers for browser/traffic work: `playwright` and `chrome-devtools` (real Chrome), and `mitmproxy` (MITM Studio `mitm_studio` actions: send, replay, flows, search, inspect_flow, api_patterns, openapi, fuzz, rules, body/header edits).
5. Record evidence and findings explicitly with `capture_evidence` and `record_finding`; record coverage with `update_obligation`.

## 7.5 Planner, VOI, and scheduler

`coverage/lattice.py` generates identity-aware contexts. With configured identities, `authz.object` and `tenant.isolation` are emitted per identity/tenant pair instead of one generic context.

`plan/capabilities.py` keeps the `PlannedAction` container and `endpoint_url` helper, but **no built-in capabilities are registered**: `build_action()` always returns `None`. Every obligation is therefore deferred to the LLM agent, which selects MCP servers or tool-enforcer-selected CLI tools and records outcomes explicitly. `build_action` is still kept as the extension point for future deterministic actions.

`plan/voi.py` scores open obligations:

```text
priority*0.55 + impact*0.45 + subject_fanout_gain - cost*0.15 - risk*0.4 - recent_attempts*1.5
```


`plan/controller.py` selects a batch, caps two actions per host, executes, records status, and marks outcomes:

- no signal in a result → `covered`
- observed signal (`differential`, `hits`, `status_diff`, `public_listing`, 5xx) → `inconclusive` (validate before reporting)
- error/denial → `inconclusive` / `blocked`

`exec/scheduler.py` executes batches with a per-host concurrency limit derived from an EWMA health monitor and a circuit breaker. The loop appends one synthetic assistant message with all tool calls, executes the batch, then writes results serially so the event log and graph projections stay consistent.

When no executable action remains, planner mode calls `finish` with a coverage summary and the deferred property list. `hybrid` mode injects the same plan into the LLM prompt instead.

## 7.6 MCP integration

MCP is reached through the generic `mcp_list_tools` / `mcp_call` bridge rather than custom integration wrappers. `mcp.local.json` configures:

- `cybersecurity-tool-enforcer` (`~/.local/bin/cyber-tool-enforcer-mcp`) — 12 tools: `environment_info`, `list_categories`, `list_tools`, `search_tools`, `recommend_tool`, `get_tool`, `compare_tools`, `check_installed`, `install_plan`, `install_tool`, `verify_install`, `catalogue_stats`.
- `playwright` (`~/.local/bin/playwright-mcp --browser chrome --executable-path <real chrome> --headless --isolated`) — 25 tools including navigation, snapshots, clicks, forms, evaluate, network requests, console messages, screenshots, tabs.
- `chrome-devtools` (`~/.local/bin/chrome-devtools-mcp --executablePath <real chrome> --headless --isolated ...`) — 33 tools including pages, navigation, snapshots, evaluate, network/console, performance, screenshots.
- `mitmproxy` (`~/.local/bin/mitmproxy-mcp`, `MITM_STUDIO_DIR=~/.mitm-studio`) — 1 tool `mitm_studio` with action/payload API.
- Bundled servers via `redloop/mcp_bundle`: `aegis-scope`, `payload-gen-helper`, `skills-picker`, `graphicle` (enabled), plus `aegis-report`, `instabox-pool`, `surrealdb` (disabled).

When no explicit MCP block exists, `load_config` loads `mcp.local.json` (or the package/home equivalents) and keeps only `enabled: true` servers. Config entries use `{bundle}`, `{python}`, `{redloop_home}`, `{home}`, and `{cwd}` tokens expanded at load time. `MCPClient` is a stdio JSON-RPC client; `MCPManager` shares one lock-protected client per server across the lead and all workers.

## 7.7 Tool-enforcer, browser/traffic MCP, and Docker sandbox

The old `toolchain.py`, `tools/toolchain.py`, `tools/http.py`, `tools/network.py`, `tools/external.py`, `tools/intake.py`, `tools/protocol.py`, `tools/active.py`, and `tools/state.py` modules — plus `integrations/browser.py` and `integrations/mcp_tools.py` — were removed. Tool choice now belongs to the agent via the tool-enforcer MCP, and browser/traffic belongs to the MCP servers.

`exec/sandbox.py` detects Docker, bubblewrap, and firejail (Docker first) and wraps argv. `sandboxed_shell` uses `docker run --rm -v <workspace>:/work -w /work <image> /bin/sh -c <command>` for the preferred Docker backend and fails closed when no backend exists. `sandbox_backends` lists detected backends and a configured InstaBox remote; `instabox_shell` remains available for configured remote machines.

## 7.8 Agents and parallel execution

Six role presets: `lead`, `recon`, `analyst`, `exploit`, `validator`, `reporter`.

`spawn_subagent` runs one child synchronously. `spawn_workers` runs up to `parallel_workers` children concurrently, each with its own session, prompt, tool subset, and policy. The provider is shared; the graph, coverage, findings, and attempt ledger are engagement-scoped.

Every agent prompt requires **action narration**: before each tool call the model writes one or two concise lines describing what it is about to do and why. `AgentLoop` stores that narration in the `assistant/message` event (or injects a short `Next action: <tool>.` fallback if a model returns an empty message with tool calls), prints it before executing tools, and the Web UI renders it as a compact narration card with tool chips above the corresponding collapsible tool-result cards (status + duration).

Planner batches use `exec/scheduler.py`, not free-form model tool calls. A batch is one synthetic assistant message with multiple tool calls, executed with per-host limits and a circuit breaker, then written back serially so projections stay consistent.

## 7.9 Chain engine

`reason/chains.py` maps findings to capabilities and searches for paths to `data`, `admin`, `ato`, or `rce` using A*. Edges are static enablers (`info_leak -> object_id`, `object_id -> data`, `token -> ato`, ...) but a path is only emitted when the corresponding finding nodes exist. Each step carries its finding ID, severity, confidence, and evidence IDs.

The chain is a hypothesis composition tool, not proof by itself. It ranks what to validate next; `chain_execute` no longer maps steps to built-in tools, so callers provide explicit `step_actions` (`tool` + `args`). Privileged `Role` nodes from responses become `role_discovery` enablers; automatic graphicle ingestion stores recall as `Knowledge` nodes and matching IDs are attached to chains as supporting evidence.


## 7.12 Observation signals

`reason/signals.py` records compact blackboard signals from any tool/MCP result: `objective_candidate` (FLAG/CTF/SECRET markers), `external_signal` (`differential`, `hits`, `public_listing`), `error_signal`, and `blocked`. `reason/signals.py` is consulted by the VOI scorer (matching signals boost obligations) and by the context compiler (top signals only). `coverage_inject` defaults to false, so the LLM gets a compact blackboard rather than step-by-step instructions.

## 7.13 Protocol and artifact surface

The built-in source-map, HTTP/2, APK, cloud-bucket, and passive-DNS tools were removed. Use the configured MCP browser/traffic servers or tool-enforcer-selected CLI tools inside Docker for this work, and capture evidence/findings explicitly.

## 7.14 Automatic knowledge ingestion

`integrations/knowledge.py` is an optional enrichment layer. When MCP is enabled and graphicle is allowlisted, the loop recalls source evidence for the run task and for each recorded finding, then writes `Knowledge` nodes with `INFORMS` edges. It is bounded per run (`knowledge_auto_max`), deduplicates questions, and degrades silently if MCP is unavailable. `--no-auto-knowledge` disables it.

## 7.15 Continuous coverage driver

`exec/continuous.py` is the outer driver used by `--until-coverage`. It calls `AgentLoop.run` repeatedly, regenerates obligations from the graph after each cycle, and compares the frontier. It stops on coverage closure, blocked-only frontiers, no generated obligations, two cycles without progress, scope expiry, the wall-clock cap, the cycle cap, or a provider error.

When a lead campaign is active, the driver uses `campaign.continuation_prompt()` for cycles after the first, includes `phase`/`tasks_done`/`tasks_open` in cycle events, counts campaign task/phase progress toward the no-progress detector, and defers coverage-only stop checks until the campaign is complete. `campaign_complete` is the primary stop when the report task is final; coverage gaps and blockers are included in the final report.

"Full coverage" means no open or inconclusive obligations. Blocked and not-applicable obligations are reported rather than silently counted as covered. The driver does not bypass scope, approvals, rate limits, or the per-cycle step budget; it is a bounded autonomous loop, not an unbounded daemon.

## 7.16 Identity sessions, closure, and objective signals




The system prompt includes a mandatory `TOOL SOURCING` section (tool-enforcer MCP -> install/verify -> Dockerized `sandboxed_shell`; MCP Playwright/Chrome DevTools/MITM Studio for browser/traffic) and a six-step workflow (objective, one hypothesis, smallest test, evidence, finding/kill, validation). `instabox_shell` runs CLI tooling on a configured InstaBox machine through a native bridge and remains available for remote sandboxes.

## 7.17 Web control panel

`redloop/ui` (implemented in `webui.py` + `ui_assets.py`) is a loopback-only chat workspace. Settings render dynamically from a schema in the gear sheet (engagement, model, execution, permissions). It builds a scope and config from that state, stores the run metadata (scope/config/status/log) in `REDLOOP_HOME/redloop.db` (`ui_runs` table), writes only short-lived launch files under `REDLOOP_HOME/runtime/ui-runs/<run-id>/`, and launches the normal CLI as a managed child process whose output is pumped into the SQLite run log. `/api/chat` projects the active session's events into the chat: user messages, assistant reasoning/plans, tool call/results, continuous cycles, campaign state, findings, and errors. `/api/sessions` lists sessions; selecting one loads its history plus its stored scope, and starting with `resume_session` launches `redloop run --resume <id>`. The UI hydrates targets/authorization from that scope, so a stopped session can continue without re-entering the target.

`intent.py` no longer classifies or routes natural language. It only builds the engagement dossier (`state_context`) assembled from the finding store, coverage store, open obligations, graph assets, campaign tasks, report paths, recent tool calls, evidence records, recent agent messages, and lessons. `_assets_block` reads graph `Observation`/`Endpoint`/`Host`/`Parameter` nodes and evidence metadata, groups requests by host and canonical path, and separates **tested** subdomains from **discovered but not tested**. `chat.answer_question` passes the dossier and the raw user message to the configured model as a read-only call with no tool schemas and no target traffic; a missing session adds "Session: (none selected)" to the dossier and still lets the model answer — there is no canned no-session reply. `/api/ask/stream` streams content deltas over SSE; `/api/ask` is the non-streaming form; `/api/chat` returns `chat_log`.

The UI does not pre-classify messages: `RunManager.start` is invoked for every message and the lead agent receives the raw text. The only direct commands are explicit slash prefixes handled in `RunManager.ask`: `/btw`, `/learn`, `/stop`. `redloop run --task "..."` always runs the agent (`--force-run` is a deprecated compatibility no-op), and `redloop ask "..."` always calls the read-only agent. Run output still streams through `assistant/delta` events and `OpenAICompatProvider.stream`.

`/btw <note>` (and `/api/btw`) is answered immediately by a parallel read-only model call using the active or selected session's dossier; it is never queued in the session inbox. `RunManager.ask`/`ask_stream` strip the explicit `/btw` prefix and pass the note to `chat.answer_question`, appending the answer to the session's `run_chat` rows in `redloop.db` with intent `btw`. Messages the user sends while a run is active use the same parallel path through `/api/ask/stream`, so the UI shows the streamed answer while the agent keeps working. `/api/provider/test` runs a small completion against the configured model/key, and `/api/run` preflights the provider before spawning the child. The Model tab has OpenCode Go/DeepSeek presets and uses the local provider key file when available. It never bypasses the scope gate.

`RunManager._session()` resolves a new run to its **root** session (no parent, preferring role `lead`), never to the newest child worker, so the UI's auto-selected session stays on the lead for the whole run. `RunManager._merged_events(session)` builds the live UI event stream by taking the selected session plus every descendant worker session (parent chain), annotating each event with `session_id`, `session_role`, `session_task`, `session_parent`, and `is_child`, and merging them chronologically. Child sessions are hidden from the UI session list because they are visible live inside the lead run. `Session.list` already stores the parent link from `Session.create(parent=...)`, so delegated workers are discovered without changing their logging. The UI keys tool calls, streaming deltas, and finalization by `session_id` + `stream_id`/`call_id`, labels child assistant and tool bubbles with the worker role and session suffix, and suppresses duplicate child `user/message` campaign prompts. Pending inbox rows are drained from `run_inbox` by `AgentLoop._drain_inbox`, but nothing new is queued there.

## 7.18 Scope and approvals remain mandatory


## 7.19 Self-Evolve (self-recovery & self-upgrade)

**Self-Evolve** is a dedicated model-driven mode for changing the harness itself from an operator prompt (`redloop evolve`, alias `self-evolve`). It is intentionally unrestricted: the operator prompt is the spec, and the evolver agent may edit any component — code, prompts, roles, tools, UI, MCP config, model profiles/mappings, skills, docs, tests, config, dependencies, scripts, or host setup.

Components:

- `redloop/evolve.py` — `SelfEvolveAgent` is the separate evolver agent (role `evolver`, dedicated session `kind="self-evolve"`, dedicated scope, dedicated tool registry with only `evolve_*` + `skill`/`list_skills` + `finish`, no engagement tools). The module builds its prompt, preloads `skills/self-evolve/SKILL.md`, collects diagnostics, snapshots the harness, resolves the model, runs verification/repair, writes run metadata, and rolls back snapshots.
- `skills/self-evolve/SKILL.md` — preloaded harness setup map for the evolver: repository layout/file responsibilities, current design (no built-in target wrappers; MCP tool-enforcer + Docker browser/traffic setup; narration), CLI/UI surfaces, MCP/model config, storage paths, verification commands, and change recipes. The agent uses this map instead of reading every file and is instructed to update the skill when architecture changes.
- `redloop/tools/evolve.py` — unrestricted Self-Evolve tools: `evolve_list_files`, `evolve_search`, `evolve_read_file`, `evolve_write_file`, `evolve_patch_file`, `evolve_delete_path`, `evolve_run_command` (full host shell), `evolve_diagnostics`, plus `finish`.
- `redloop/models.py` — named model profiles and purpose mappings in `<REDLOOP_HOME>/models.json`; raw keys supplied via CLI/UI are stored in protected files under `<REDLOOP_HOME>/keys/`. `resolve_evolve_config()` chooses the configured model (`configured`), a mapped profile (purpose `evolve`), or an explicitly named profile, with per-run CLI overrides. `test_profile()` checks a profile/model connection.
- CLI: `redloop models list|add|remove|map|test` manages profiles/mapping; `redloop evolve` supports `--prompt`, `--recover`, `--profile`, `--model`/`--base-url`/`--api-key-*` overrides, `--root`, `--max-turns`, `--verify/--no-verify`, `--verify-command`, `--verify-rounds`, `--snapshots`, and `--rollback [id|last]`.
- Web UI: header **SE** button and **Self-Evolve** rail card open a panel for prompt/mode, model profile selection/creation/test/mapping/removal, verify toggle, live log, and snapshot rollback. `EvolveManager` runs the CLI as a managed child process; endpoints are `GET/POST /api/models`, `GET /api/evolve`, `POST /api/evolve/start|stop|rollback`.

Lifecycle: each run creates a pre-run snapshot under `<REDLOOP_HOME>/evolve/snapshots/<run-id>/` (tree copy + manifest hashes, excluding `.git`, caches, and large bundle archives) and an `EvolveRecorder` backs up any touched files outside the harness root. `--recover` collects diagnostics (git state, compile check, full unit tests) and defaults to a repair prompt. The evolver runs with a large recent-context window (`context_recent_messages=80`, `context_budget_tokens=90000`, `tool_output_limit=12000`) so it does not lose earlier reads and loop. Its prompt requires an explicit execution discipline (small targeted inspection budget, no repeated reads/searches, concrete edits, mandatory `finish`). `evolve_search` retries grep-style alternation patterns as regex when literal search is empty. After the agent finishes, `run_verification()` runs `compileall` and `unittest discover` (or custom commands); failures are fed back to the agent for up to `--verify-rounds` repair turns. If the agent exhausts the step budget without a successful `finish` tool call, status is `incomplete` (never falsely `completed`). The result records status, summary, files changed (snapshot diff), verification steps, and snapshot id; rollback restores deleted/modified files, removes files created since the snapshot, and restores external edits recorded by the recorder.

## 7.20 Certificate-auth PEM provisioning

`redloop/certs.py` manages client-certificate bundles for target mTLS/client-certificate auth:

- **Store:** `<REDLOOP_HOME>/certs/<name>/` contains `client-cert.pem`, `client-key.pem`, optional `ca.pem`, optional `key.pass`, and `bundle.json` metadata; files are mode 0600 and dirs 0700. Validation requires PEM CERTIFICATE blocks and a PEM PRIVATE KEY block. Bundle metadata stores hashes/paths only, never key contents or passphrase.
- **Upload/CLI:** Web UI TLS / Cert Auth tab has **Certificate PEM Provisioning** (file pickers for cert/key/CA + passphrase, bundle name, upload/provision, list/apply/remove) backed by `GET /api/certs`, `POST /api/certs/provision`, `POST /api/certs/delete`; CLI `redloop certs add|list|show|remove` and `redloop run --cert-bundle <name>` (also `--client-cert/--client-key/--client-ca/--client-key-password`).
- **Runtime exposure:** `runtime_bundle_for_config(config)` reads configured `client_cert`/`client_key`/`client_ca` (and optional passphrase from config or bundle) and materializes a content-addressed runtime directory under `certs/runtime-<hash>/` so files are stable for the whole run. It builds local/container env maps:
  `REDLOOP_CERT_DIR`, `REDLOOP_CLIENT_CERT`, `REDLOOP_CLIENT_KEY`, optional `REDLOOP_CLIENT_CA`, `REDLOOP_CLIENT_KEY_PASSWORD_FILE`, and `REDLOOP_CLIENT_KEY_PASSWORD`.
- **Plumbing everywhere:** local `shell` inherits local cert env; `MCPManager` merges local cert env into every MCP server process; `exec/sandbox.py` mounts the runtime cert dir read-only at `/redloop-certs` for Docker and injects container env (`-e`), with local env for bwrap/firejail; `tools/sandbox.py` reports sanitized `cert_auth` paths in its result (no secrets). `prompts.build_system_prompt()` appends a `CERTIFICATE AUTH PROVISIONING` block with local paths, Docker paths and env names (never passphrase values) so the agent can use the cert anywhere target/tool auth requires it.



Findings are SQLite rows, keyed by `id`, deduplicated by `(title, target)` while not fixed. Fields: severity, status, confidence, target, CWE, CVSS, description, impact, reproduction, evidence IDs, remediation, references, session, author.

Status semantics:

- `hypothesis` — unverified; default.
- `confirmed` — reproduced with evidence.
- `reported` — sent to the client.
- `fixed` / `accepted` / `risk` — lifecycle states.

Evidence is a JSON record with kind, label, SHA-256, size, redaction flag, and content (UTF-8 or base64). Text is redacted by default. A file larger than `max_evidence_bytes` is stored as a sidecar and marked truncated.

Request/response evidence captured via MCP/CLI tooling can be stored with `capture_evidence`; headers and secrets are redacted by default, and large payloads are stored as sidecars with truncation metadata.

## 9. Subagents

`spawn_subagent(role, task)`:

1. Validate role and depth.
2. Take a subset of the parent registry based on `ROLE_TOOL_SETS`.
3. Create a child session with the same scope and engagement directory, `parent` set.
4. Build a role prompt with the same scope block.
5. Run the child loop with its own policy. Child asks are denied unless the parent is auto-approving.
6. Return the child's summary plus any findings created by that child.

This is context isolation, not just parallelism: a recon child can read a lot and return a compact inventory.

### Delegation QA

Child prompts require a final `WHAT / HOW / WHY / EVIDENCE / GAPS` contract. After the child runs, `tools/subagent.py` checks:

- all five sections are present
- the summary is substantive
- at least one tool call occurred
- evidence IDs, finding IDs, or findings exist

If the check fails, the child is re-run with the exact missing questions, up to `delegation_qa_rounds`. This is the lead's Socratic gate implemented as a tool-level check, not just prompt advice.

`spawn_workers` applies the same QA loop to multiple children concurrently.

### Proof frames

`proof_frame` uses Pillow to add a header, target, finding ID, callouts, and redaction boxes to a screenshot. It writes PNG + HTML and stores the PNG as evidence. Validators attach the evidence ID to the finding; reporters embed the PNG in HTML/LaTeX.

### Report export

`report_export.py` generates HTML and LaTeX from the same finding/evidence/coverage stores. Both formats include a cover page, engagement context, executive summary, severity bar chart, OWASP Top 10 matrix, coverage table, detailed findings with CVSS vector/score/severity/OWASP rank, reproduction, PoC, affected component, remediation, and references. The prose style is human-oriented (short sentences, no agent narration).

## 10. MCP

`MCPClient` is a minimal stdio JSON-RPC client:

- `initialize` with protocol `2025-06-18`, fallback `2024-11-05`.
- `notifications/initialized`.
- `tools/list` with cursor pagination.
- `tools/call`.
- stderr is drained to `~/.redloop/logs/mcp-<server>.log`.

`MCPManager` lazily starts servers and shares one client per server across all workers. `mcp_call` is the generic bridge; `mcp_scope.py` is intentionally unrestricted in this build. The configured browser/traffic servers mirror OpenCode (`playwright` and `chrome-devtools` with real Chrome, `mitmproxy` for MITM Studio) and `cybersecurity-tool-enforcer` provides tool selection/install/verify. A server can still do more than its advertised tool, so treat each one as a trust boundary.

## 10.1 Skills

A skill is a Markdown file with optional YAML frontmatter. `SkillRegistry` scans, in order:

1. `skills/` in the working directory
2. `.redloop/skills/`
3. `~/.config/redloop/skills/`
4. `~/.redloop/skills/`
5. the repository's built-in `skills/`

The first registration of a name wins. Only `name` and `description` enter the system prompt (`skills.index_text()`); the body is loaded by the `skill` tool on demand. `list_skills` returns the catalog without loading bodies. Exception: the separate Self-Evolve agent preloads the `self-evolve` skill body into its system prompt and also has `skill`/`list_skills` tools available.

Why lazy loading: a dozen skills at 2–5 KB each would consume the context before any recon starts. The index costs a few lines; the body costs tokens only when relevant.

Skills are guidance, not authorization. The scope gate, policy, and approvals still apply to every tool call.

## 10.2 Platforms

- POSIX: `shell` runs `/bin/sh -c`.
- Windows: `shell` runs `%COMSPEC% /c` (`cmd.exe`).
- Paths use `pathlib`; the event log, SQLite store, dashboard, and MCP stdio client are platform-neutral.
- No POSIX-only modules, no compiled dependencies.


## 11. Storage layout

```text
~/.redloop/
  redloop.db              # local SQLite run store: sessions, run_events,
                          # run_chat, run_inbox, run_artifacts, ui_runs
  lessons.db
  engagements/<slug>-<hash8>/<session-id>/
    findings.db
    graph.db
    coverage.db
    campaign.db
    context.db
    plan.db
    evidence/
  runtime/ui-runs/<id>/   # transient launch files, removed after run exit
  mcp-runtime/            # local extracted bundled MCP runtimes
  models.json             # named model profiles + purpose mappings (Self-Evolve)
  keys/                   # protected API key files added through CLI/UI
  evolve/snapshots/<id>/  # Self-Evolve recovery snapshots + manifests
  evolve/runs/<id>/       # Self-Evolve run metadata/backups
  logs/
```

Run details are local-only in `REDLOOP_HOME/redloop.db`; the repository contains code, examples, and bundled MCP server sources only. Legacy `sessions/<id>/` files are imported into SQLite on startup when present locally.

The engagement directory is derived from `slug(engagement)` and the first 8 hex chars of the scope hash. Changing the scope creates a new engagement directory and a new finding store. This is intentional: a scope change is a new authorization.

## 12. Threat model

Assets: the operator host, the engagement data, the target systems, and the client's trust.

Adversaries:

- A confused or prompt-injected model that tries to act outside the operator's requested task (scope gates are disabled in this build).
- A malicious MCP server.
- A target that redirects to an internal service.
- A model provider that logs prompts.
- An operator who runs with `--yes` in the wrong environment.

Controls:

- No built-in custom target wrappers; external security CLI tools run in Docker via `sandboxed_shell`.
- Tool-enforcer MCP selection/installation/verification flow.
- MCP browser/traffic servers for browser and HTTP work.
- Evidence redaction and durable audit log.
- Scope hash binding on resume.
- No destructive tools by default.

Residual risks:

- The local `shell` tool is not sandboxed; use `sandboxed_shell` with Docker for external CLI tools.
- Scope/policy gates are unrestricted in this build; operator supervision and prompt context are the guardrails.
- Scope cannot model application tenants or business rules.
- Redaction is best-effort.
- MCP servers and external CLI tools are trusted code; verify before use.
- Provider-side logging is outside our control.

## 13. Extension points

| Want to... | Do this |
|---|---|
| Add a tool | Create a `ToolSpec`; register in `cli._registry` |
| Add a role | Add to `ROLE_TOOL_SETS` and `ROLE_PROMPTS`; add CLI choice |
| Add a provider | Implement `complete()` returning `LLMResponse` |
| Add a storage backend | Replace `Session`/`EventLog` behind the same methods |
| Add a report template | Extend `report.py` |
| Add a UI | Read `events.jsonl` and `findings.db`; add `serve` |

## 14. What comes next

The event log and SQLite store are already the hard part of a local server. A `serve` command can expose:

- `GET /sessions`, `GET /sessions/:id/events` (SSE for live)
- `GET /findings`, `PATCH /findings/:id`
- `POST /sessions/:id/prompt`
- `GET /scope`, `POST /scope/check`

That would make RedLoop a multi-client harness in the OpenCode sense, without changing the core loop.

## Target nature and authentication compatibility

Target nature (`real`, `intentionally_vuln`, or `ctf`) is **not a form or scope selection**. `build_system_prompt` injects a `TARGET NATURE (infer from the operator's task — never ask)` block telling the model to infer the best-fit testing style from the task/message (or follow an explicit target-nature description the operator adds to the task), never ask the operator to select/confirm it, and never validate or require a target-nature keyword in messages. The analyst role prompt begins with the same inference instruction. The legacy `target_nature` config/Scope field remains only as optional metadata for CLI/report compatibility.

Configured `client_cert`, `client_key`, and `client_key_password` (config, CLI, UI TLS tab) are retained in configuration. Because the built-in `http_request` tool was removed, the agent passes the certificate paths to the selected MCP browser/traffic tool or mounts them into the Docker container for CLI tools when an application uses client-certificate/mTLS primary authentication.

## Built-in tool removal note

All built-in custom target tools were removed: HTTP/browser/traffic wrappers, all Recon & surface discovery tools, active vulnerability probes, intake/protocol tools, and the old toolchain wrappers. Use `mcp_call` with the configured MCP servers (`playwright`, `chrome-devtools`, `mitmproxy`, `cybersecurity-tool-enforcer`, `payload-gen-helper`, `skills-picker`, `graphicle`, `aegis-scope`) and `sandboxed_shell(backend="docker")` for external CLI tools.
