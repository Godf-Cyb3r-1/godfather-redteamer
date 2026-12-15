# RedLoop Architecture

This document explains how the harness is put together and why. It is written to be read before changing the loop, the policy, or the scope matcher.

## 1. Requirements

RedLoop is optimized for five requirements:

1. **Authorization is enforceable.** A tool call to an out-of-scope target must fail even if the model insists.
2. **Every action is auditable.** The model's messages, tool calls, policy decisions, and results are durable.
3. **Evidence is first-class.** A finding without a reproducible capture is a hypothesis, not a finding.
4. **The operator stays in control.** Shell and active requests require approval by default.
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

`http_request` resolves the host before connecting and passes the addresses into `check_url`, so a DNS name that resolves into a private range is caught. Redirects are followed manually and each hop is re-checked. This blocks the classic "in-scope URL redirects to metadata" bypass.

`dns_lookup` checks before and after resolution. `port_check` checks the host and every port. `tls_info` checks host:port.

The rate limiter is a per-host sliding window plus a global request budget. `http_request` reserves before every hop.

## 6. Policy matrix

| Tool action | Default | Conditions |
|---|---|---|
| `local`, `evidence`, `findings` | allow | Local state only |
| `recon` | allow | Host/port must be in scope |
| `http` GET/HEAD/OPTIONS | allow | URL in scope; rate limit |
| `http` POST/PUT/PATCH/DELETE | deny | Needs `--allow-active` **and** scope `exploit`/`write`; then `ask` unless `http_approval=never` |
| `shell` | ask | `shell_mode=deny` disables; `allow` skips the prompt |
| `mcp` | deny | Needs `--allow-mcp`, configured server, allowlisted tool; otherwise ask/deny |
| `subagent` | allow | Depth < `max_subagent_depth` |

Approvals have three effects: `allow`, `ask`, `deny`. The interactive approver offers once/session/deny; `--yes` auto-approves; `--non-interactive` denies all asks. A child subagent never prompts the parent terminal: it inherits auto-approval only if the parent has it, otherwise it denies asks.

## 7. Tool registry

A `ToolSpec` is:

```python
ToolSpec(
    name="http_request",
    description="...",
    parameters={"type": "object", ...},   # JSON Schema subset
    handler=fn,                            # (ToolContext, args) -> ToolResult
    action="http",
    active=True,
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

- `http_request` → `HOST HAS_SERVICE SERVICE`, `SERVICE HAS_ENDPOINT ENDPOINT`, `ENDPOINT HAS_PARAMETER PARAMETER`, `ENDPOINT RETURNS OBSERVATION`, `OBSERVATION SUPPORTED_BY EVIDENCE`, in-scope `ENDPOINT REFERENCES HOST`
- `dns_lookup` → `HOST RESOLVES_TO IP`
- `port_check` → `HOST EXPOSES SERVICE`
- `tls_info` → `SERVICE PRESENTS CERTIFICATE`
- `capture_evidence` → `EVIDENCE`
- `record_finding` → `FINDING AFFECTS target`, `FINDING SUPPORTED_BY EVIDENCE`
- `spawn_subagent` → `SESSION SPAWNED SESSION`
- `mcp_call` → `SESSION PRODUCED/USED_MCP OBSERVATION`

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

1. projects the result into the graph,
2. regenerates obligations,
3. injects a `user/message` with source `coverage` when new obligations appear, listing the top five.

The model sees `next_obligations`/`update_obligation` tools, so the frontier is actionable without a human re-prompting it.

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

`orchestrator.py` holds `MasterPlanner`, which decides one move per step: `execute` (direct high-VOI tool actions), `delegate` (next campaign tasks), `plan` (closed gate or no executable action), `wait` (resource saturation), or `finish` (campaign/coverage complete). Its decision includes live `capacity` from `exec/resources.py`; delegation and execute plans are capped by `capacity.workers`. `master.record()` appends a `master/plan` event. Tools `health_check` and `master_plan` (`tools/orchestration.py`) expose the same state to hybrid/LLM agents.

`exec/resources.py` samples CPU count/load per core, available memory from `/proc/meminfo`, disk free, and active workers. `WorkerCapacity` is computed from those metrics (healthy/guarded/throttled/critical/saturated) and `reserve()`/`release()` provide an atomic active-worker budget shared by Scheduler and subagent workers. `config.max_parallel_workers`, `min_free_memory_mb`, and `min_free_disk_mb` bound capacity.

`exec/scheduler.py` submits actions in waves: before each wave it recomputes capacity with current in-flight futures plus other active workers. If no slots remain, unsubmitted actions return `resource_deferred` errors instead of launching. `spawn_workers` (`tools/subagent.py::_run_in_waves`) uses the same reserved budget; waves shrink as health drops, and tasks beyond capacity are returned in `deferred`. `CampaignOrchestrator.delegate_many()` runs multiple tasks through `spawn_workers` and maps ordered worker results back to campaign tasks; deferred tasks return to `pending`. In `autonomy=planner`, `AgentLoop` runs `master.plan()` each step and executes its decision through `_run_plan_batch`.

MCP sessions are shared: `MCPManager` keeps one lock-protected `MCPClient` per server, and `MCPClient.start` is serialized so concurrent workers reuse the existing process/session. Client call/error counters and running PIDs are exposed by `MCPManager.stats()` and `health_check`.

## 7.2.1.2 Stealth / low-observability mode

`config.stealth_mode` (Settings → Permissions toggle, `--stealth` CLI flag, beta) enables `stealth.StealthProfile`. `AgentLoop` creates one profile per run and puts it on `ToolContext.stealth`; child agents share the parent profile. `ToolRegistry.execute` calls `stealth.before_request()` before `recon`/`active` tools (randomized 0.08–0.35 s jitter by default from `config.stealth_min_delay`/`stealth_max_delay`, also exposed in Settings → Permissions and `--stealth-min-delay`/`--stealth-max-delay`), `http_request` applies `stealth.headers()` and paces every hop, and `proxy_control` send/replay gets the same header profile. In `cmd_run`, stealth mode sets `SystemHealth.hard_limit` and `Scheduler.max_workers` to 1, so master planning, worker waves, and campaign delegations all serialize to one active worker. Scope, policy, and rate limiting are untouched. The profile shapes RedLoop's own traffic only; it does not touch target logs or provide anonymity.

## 7.2.1.3 Local trace cleanup

`trace_cleanup.py` implements opt-in cleanup of RedLoop's own local traces (`config.cleanup_traces`, Settings → Permissions toggle, `--cleanup-traces` / `--no-cleanup-traces`; default off). After a run finishes, `cmd_run` calls `maybe_cleanup_traces(cfg, session, run_dir, run_id=...)`; it fires only when `FindingStore.list(status="confirmed")` contains at least one non-info finding. `cleanup_session_traces` deletes the selected session's event/chat/inbox/artifact rows from the local SQLite run store (`REDLOOP_HOME/redloop.db`) and clears the current UI run's stored log. The session metadata row, findings, evidence, reports, and target-side logs are preserved; any legacy `run.log` cleanup is confined to `REDLOOP_HOME/ui-runs`.

## 7.2.1.4 Target trace and log cleanup

`config.cleanup_target_traces` (Settings → Permissions toggle **Remove target traces and logs after confirmed finding**, CLI `--cleanup-target-traces` / `--no-cleanup-target-traces`; default off) injects a cleanup guidance block into the system prompt and does not register a dedicated cleanup tool. The agent chooses target-specific cleanup actions intelligently using existing tools: `http_request`/`proxy_control` for application/admin log-clearing endpoints or uploaded artifacts, and `shell`/`instabox_shell` for target-side log truncation, temp files, webshells, or test accounts. The agent inspects first, adapts to the target, and verifies cleanup before finishing.

## 7.2.2 Lessons and host hygiene

`lessons.py` persists operator feedback, tool-failure patterns, and delegation QA gaps in `<REDLOOP_HOME>/lessons.db`. Defaults cover host normalization, in-scope/corp confirmation, argument types, and tool hygiene. `AgentLoop` injects `[LEARNED LESSONS]` with IDs at every run; `workflow_plan` optionally records cited lesson IDs in the `workflow/plan` event. Tool errors are observed automatically; `record_lesson`/`list_lessons` and the UI `/learn <lesson>` command provide explicit feedback.

`targets.py` owns hostname hygiene. `normalize_host` rejects mailboxes and malformed names; `normalize_hosts` dedupes, rejects MX-only/MX-like entries, and scope-checks; `resolve_hosts` marks every candidate resolved, unresolved with its reason, or deferred past `max_hosts`. `subdomain_enum` and `passive_dns` use this normalization and return `rejected`/`mx_only` lists. `host_triage` is the model-facing tool for discovered lists; its result is compact (host lists, reasons, addresses for the first 20 resolved hosts) so large inventories are not truncated. The chat dossier filters mailbox/MX entries from graph and evidence assets. In-scope internal/corp-looking hosts are retained for resolution, never silently skipped.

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

## 7.4 External recon

The external tools are not separate network stacks. `subdomain_enum`, `crawl`, `js_analyze`, `api_discover`, and `auth_compare` route target traffic through `http_request`, so scope, rate limits, evidence, graph projection, and coverage generation are identical to a manual request.

- `crawl` — bounded same-site BFS; each page is fetched, evidenced, and projected.
- `js_analyze` — extracts in-scope API paths, URLs, and parameter names from JavaScript.
- `api_discover` — probes common OpenAPI/GraphQL/actuator/version paths.
- `auth_compare` — sends the same request as two configured identities and diffs status, length, and JSON keys. Identity headers come from `identities` in config or scope; values support `${ENV}` expansion and are never returned.
- `subdomain_enum` — certificate transparency plus a bounded DNS wordlist; only in-scope results enter the graph.

All are GET-only. Active methods remain on the normal `http_request` path with policy and `--allow-active`.

## 7.5 Planner, VOI, and scheduler

`coverage/lattice.py` generates identity-aware contexts. With configured identities, `authz.object` and `tenant.isolation` are emitted per identity/tenant pair instead of one generic context.

`plan/capabilities.py` is a capability contract table. Each capability declares the tool, covered properties, cost, risk, and a deterministic argument builder. `build_action()` returns an executable action only when preconditions are met (URL, identity pair, host/port, scope-visible services). Properties such as injection or state transitions return `None` and become deferred work for the LLM.

`plan/voi.py` scores open obligations:

```text
priority*0.55 + impact*0.45 + subject_fanout_gain - cost*0.15 - risk*0.4 - recent_attempts*1.5
```

An attempt ledger in `plan.db` prevents repeats within an hour. `plan/planner.py` merges duplicate actions (same tool + args) so one `auth_compare` covers object, field, and tenant obligations for the same URL and identity pair.

`plan/controller.py` selects a batch, caps two actions per host, executes, records status, and marks outcomes:

- deterministic recon/TLS/authz checks → `covered`
- a differential in `auth_compare` → `inconclusive` (needs validation)
- scope/policy denial or operational failure → `blocked`/`inconclusive`

`exec/scheduler.py` executes batches with a per-host concurrency limit derived from an EWMA health monitor and a circuit breaker. The loop appends one synthetic assistant message with all tool calls, executes the batch, then writes results serially so the event log and graph projections stay consistent.

When no executable action remains, planner mode calls `finish` with a coverage summary and the deferred property list. `hybrid` mode injects the same plan into the LLM prompt instead.

## 7.6 MCP integration

`integrations/mcp_tools.py` wraps the local servers through the existing `mcp_call` allowlist:

- graphicle: `recall_project`, `shortest_path`, `get_neighbors`
- skills-picker: `plan_skills`
- tool-enforcer: `recommend_tools`, `check_tools`

The wrappers require `allow_mcp`, a configured server, and an allowlist entry. They do not bypass policy by opening a new transport; they use the same stdio MCP client and log stream. When no explicit MCP block exists, `load_config` loads `mcp.local.json` (or the package/home equivalents) and keeps only `enabled: true` servers.

Servers may declare an `ensure` block (`url`, `command`, `timeout`). `ensure_mcp_servers` checks the URL and detaches the command when it is not answering; this is how the MITM Studio console is started before a run. `proxy_control action=ensure` performs the same check mid-run.

## 7.7 Toolchain, browser, proxy, sandbox

`toolchain.py` is an on-demand installer. It detects Termux/Linux/macOS/Windows, checks `shutil.which`, and returns a per-OS command plan. `tool_ensure(install=true)` executes only when `allow_install` is true (`lab`/`auto` modes). The catalog carries a small common baseline, not a full tool dump.

`integrations/browser.py` selects `playwright-headless`, `playwright-headed`, `chrome-devtools-headless`, or `chrome-devtools-headed` from MCP config and calls the appropriate navigate/snapshot tool. `proxy_control` wraps the MITM Studio action API: `send`/`replay`/`fuzz` are scope-checked, saved as evidence, and normalized into the same payload shape as `http_request` so coverage feedback works. `proxy_control` auto-starts the Studio proxy and can `ensure` the backend. Its normalized HTTP results and `browser_open`/`browser_action` results are projected into the graph (endpoint/observation), so MCP traffic grows the surface model instead of only updating existing obligations. `api_discover` is removed from the model's registry; the planner uses `proxy_control` for `http.read`/`http.method` when MITM Studio is configured.

`exec/sandbox.py` detects bubblewrap, firejail, or Docker and wraps argv. `sandboxed_shell` fails closed when no backend exists. Network access is retained; filesystem effects are confined.

## 7.8 Agents and parallel execution

Six role presets: `lead`, `recon`, `analyst`, `exploit`, `validator`, `reporter`.

`spawn_subagent` runs one child synchronously. `spawn_workers` runs up to `parallel_workers` children concurrently, each with its own session, prompt, tool subset, and policy. The provider is shared; the graph, coverage, findings, and attempt ledger are engagement-scoped.

Planner batches use `exec/scheduler.py`, not free-form model tool calls. A batch is one synthetic assistant message with multiple tool calls, executed with per-host limits and a circuit breaker, then written back serially so projections stay consistent.

## 7.9 Chain engine

`reason/chains.py` maps findings to capabilities and searches for paths to `data`, `admin`, `ato`, or `rce` using A*. Edges are static enablers (`info_leak -> object_id`, `object_id -> data`, `token -> ato`, ...) but a path is only emitted when the corresponding finding nodes exist. Each step carries its finding ID, severity, confidence, and evidence IDs.

The chain is a hypothesis composition tool, not proof by itself. It ranks what to validate next. Privileged `Role` nodes from responses become `role_discovery` enablers; `knowledge_ingest` stores graphicle recall as `Knowledge` nodes and matching IDs are attached to chains as supporting evidence.

`reason/executor.py` turns a chain into actions. Each step is policy-checked, scope-checked by its tool, executed, and recorded with an HTTP status and evidence ID. The executor stops on scope/policy denial or after a small error budget; `chain_execute` and `redloop chain execute` expose it. It maps `object_id`/`auth_bypass`/`admin` to `auth_matrix` when identities exist, `write` to `state_probe`, and read-only capabilities to `http_request`.

## 7.10 Schema intake and state

`intake/openapi.py` parses OpenAPI JSON and creates endpoints, parameters, object types, and state-action nodes. `tools/intake.py` also performs GraphQL introspection and a WebSocket handshake. State-action paths generate `state.transition`, `state.idempotency`, and `race.condition` obligations.

`reason/fsm.py` groups transitions by object. It prefers explicit `TRANSITIONS_TO` edges, falls back to the final action segment in observed paths, and emits an ordered state list plus reverse-order pairs. `fsm_probe` executes late transitions first, then early ones, and reports `out_of_order_accepted` with evidence. The planner maps `state.transition` obligations to this probe.

## 7.11 Auth-flow probes

`tools/state.py` implements the auth-flow layer:

- `csrf_probe` extracts form/meta tokens and compares a form-encoded submit with and without the token.
- `session_fixation_probe` learns a session cookie, plants an attacker-chosen value, logs in with a configured identity recipe, and checks whether the value survives authentication.
- `oauth_redirect_probe` tries attacker host, userinfo, suffix, and scheme-relative `redirect_uri` variants against an authorize endpoint.
- `mfa_probe` sends empty/placeholder OTP codes and can replay a valid code.
- `sso_probe` reads SAML metadata and submits an unsigned marker assertion to the ACS.

Every network call goes through `http_request`, so scope, redirects, rate limits, cookies, and evidence are shared with manual requests. Write methods still require `allow_active` and a write-granting scope.

`tools/active.py` adds `input_probe` (baseline vs markers, reflection/status/error differentials), `mass_assignment_probe` (privilege/billing fields), `state_probe` (replay/race), `ssrf_probe`, `xxe_probe`, `upload_probe`, and `deserialization_probe`. All are active HTTP actions and go through policy.

`http_request` maintains a per-session cookie jar. `auth_compare`/`auth_matrix` accept method and body, allowing state-changing authorization comparisons when active mode is enabled.

## 7.12 Observation signals

`reason/signals.py` records compact blackboard signals: authorization differentials, active differentials, data-exposure candidates, high-value surfaces, blocks, auth-flow signals, public buckets, and source leaks. `reason/signals.py` is consulted by the VOI scorer (matching signals boost obligations) and by the context compiler (top signals only). `coverage_inject` defaults to false, so the LLM gets a compact blackboard rather than step-by-step instructions.

## 7.13 Protocol and artifact surface

`tools/protocol.py` covers the non-HTML surface:

- `js_sourcemap` fetches `.map` files, extracts sources, routes, and redacted secret indicators, and reconstructs sources under the engagement directory.
- `http2_probe` checks TLS ALPN `h2`, sends the HTTP/2 preface, parses the server SETTINGS frame, and tests `h2c` upgrade handling.
- `apk_analyze` inspects APK manifest strings, DEX/asset URLs and API paths, native ABIs, and redacted secret indicators; a URL download is scope-checked and capped.
- `cloud_bucket_probe` checks S3/GCS/Azure endpoints for anonymous bucket listing and skips out-of-scope providers.
- `passive_dns` combines certificate transparency and DNS-over-HTTPS with scoped DNS records.

## 7.14 Automatic knowledge ingestion

`integrations/knowledge.py` is an optional enrichment layer. When MCP is enabled and graphicle is allowlisted, the loop recalls source evidence for the run task and for each recorded finding, then writes `Knowledge` nodes with `INFORMS` edges. It is bounded per run (`knowledge_auto_max`), deduplicates questions, and degrades silently if MCP is unavailable. `--no-auto-knowledge` disables it.

## 7.15 Continuous coverage driver

`exec/continuous.py` is the outer driver used by `--until-coverage`. It calls `AgentLoop.run` repeatedly, regenerates obligations from the graph after each cycle, and compares the frontier. It stops on coverage closure, blocked-only frontiers, no generated obligations, two cycles without progress, scope expiry, the wall-clock cap, the cycle cap, or a provider error.

When a lead campaign is active, the driver uses `campaign.continuation_prompt()` for cycles after the first, includes `phase`/`tasks_done`/`tasks_open` in cycle events, counts campaign task/phase progress toward the no-progress detector, and defers coverage-only stop checks until the campaign is complete. `campaign_complete` is the primary stop when the report task is final; coverage gaps and blockers are included in the final report.

"Full coverage" means no open or inconclusive obligations. Blocked and not-applicable obligations are reported rather than silently counted as covered. The driver does not bypass scope, approvals, rate limits, or the per-cycle step budget; it is a bounded autonomous loop, not an unbounded daemon.

## 7.16 Identity sessions, closure, and objective signals

`auth_compare`/`auth_matrix` bootstrap an identity's `login` recipe into a per-identity cookie jar and cache the resulting headers, so authorization obligations can execute with real sessions instead of static headers only. `http_request` supports `body_format: "form"` for form logins.

`id_enumerate` walks a URL template across an ID range/list, records evidence, and reports status/length differences plus objective-like matches. `reason/signals.py` scans every tool result for `FLAG{}` / `CTF{}` / `SECRET{}` and emits `objective_candidate`.

Coverage generation skips static assets and non-dynamic pages for authorization/tenant obligations, keeping the frontier meaningful. For object-ID endpoints, the planner falls back to `id_enumerate` when only one identity is configured, rather than deferring the obligation. The `finish` tool has a closure gate: exploit/validator sessions with evidence but no finding must record one or force with a reason. Shell commands that mention an in-scope target are denied unless `allow_shell_network` is enabled.

The system prompt includes a mandatory tool-routing table and a six-step workflow (objective, one hypothesis, smallest test, evidence, finding/kill, validation). `instabox_shell` runs CLI tooling on a configured InstaBox machine through a native bridge; this is the preferred sandbox on hosts that cannot run Docker.

## 7.17 Web control panel

`redloop/ui` (implemented in `webui.py` + `ui_assets.py`) is a loopback-only chat workspace. Settings render dynamically from a schema in the gear sheet (engagement, model, execution, permissions). It builds a scope and config from that state, stores the run metadata (scope/config/status/log) in `REDLOOP_HOME/redloop.db` (`ui_runs` table), writes only short-lived launch files under `REDLOOP_HOME/runtime/ui-runs/<run-id>/`, and launches the normal CLI as a managed child process whose output is pumped into the SQLite run log. `/api/chat` projects the active session's events into the chat: user messages, assistant reasoning/plans, tool call/results, continuous cycles, campaign state, findings, and errors. `/api/sessions` lists sessions; selecting one loads its history plus its stored scope, and starting with `resume_session` launches `redloop run --resume <id>`. The UI hydrates targets/authorization from that scope, so a stopped session can continue without re-entering the target.

`intent.py` no longer classifies or routes natural language. It only builds the engagement dossier (`state_context`) assembled from the finding store, coverage store, open obligations, graph assets, campaign tasks, report paths, recent tool calls, evidence records, recent agent messages, and lessons. `_assets_block` reads graph `Observation`/`Endpoint`/`Host`/`Parameter` nodes and evidence metadata, groups requests by host and canonical path, and separates **tested** subdomains from **discovered but not tested**. `chat.answer_question` passes the dossier and the raw user message to the configured model as a read-only call with no tool schemas and no target traffic; a missing session adds "Session: (none selected)" to the dossier and still lets the model answer — there is no canned no-session reply. `/api/ask/stream` streams content deltas over SSE; `/api/ask` is the non-streaming form; `/api/chat` returns `chat_log`.

The UI does not pre-classify messages: `RunManager.start` is invoked for every message and the lead agent receives the raw text. The only direct commands are explicit slash prefixes handled in `RunManager.ask`: `/btw`, `/learn`, `/stop`. `redloop run --task "..."` always runs the agent (`--force-run` is a deprecated compatibility no-op), and `redloop ask "..."` always calls the read-only agent. Run output still streams through `assistant/delta` events and `OpenAICompatProvider.stream`.

`/btw <note>` (and `/api/btw`) is answered immediately by a parallel read-only model call using the active or selected session's dossier; it is never queued in the session inbox. `RunManager.ask`/`ask_stream` strip the explicit `/btw` prefix and pass the note to `chat.answer_question`, appending the answer to the session's `run_chat` rows in `redloop.db` with intent `btw`. Messages the user sends while a run is active use the same parallel path through `/api/ask/stream`, so the UI shows the streamed answer while the agent keeps working. `/api/provider/test` runs a small completion against the configured model/key, and `/api/run` preflights the provider before spawning the child. The Model tab has OpenCode Go/DeepSeek presets and uses the local provider key file when available. It never bypasses the scope gate.

`RunManager._session()` resolves a new run to its **root** session (no parent, preferring role `lead`), never to the newest child worker, so the UI's auto-selected session stays on the lead for the whole run. `RunManager._merged_events(session)` builds the live UI event stream by taking the selected session plus every descendant worker session (parent chain), annotating each event with `session_id`, `session_role`, `session_task`, `session_parent`, and `is_child`, and merging them chronologically. Child sessions are hidden from the UI session list because they are visible live inside the lead run. `Session.list` already stores the parent link from `Session.create(parent=...)`, so delegated workers are discovered without changing their logging. The UI keys tool calls, streaming deltas, and finalization by `session_id` + `stream_id`/`call_id`, labels child assistant and tool bubbles with the worker role and session suffix, and suppresses duplicate child `user/message` campaign prompts. Pending inbox rows are drained from `run_inbox` by `AgentLoop._drain_inbox`, but nothing new is queued there.

## 7.18 Scope and approvals remain mandatory

The protocol/artifact/chain tools do not bypass the scope gate. `http_request` checks every URL and redirect hop; direct socket code (`http2_probe`) re-checks host, port, and resolved IPs; bucket/source-map/APK URL fetches check scope before the first byte. Active flows (`csrf_probe`, `fsm_probe`, `mfa_probe`, `sso_probe`, `session_fixation_probe`, `chain_execute` writes) check `allow_active` and the scope's write/exploit grant even when invoked by the planner.

## 8. Findings and evidence

Findings are SQLite rows, keyed by `id`, deduplicated by `(title, target)` while not fixed. Fields: severity, status, confidence, target, CWE, CVSS, description, impact, reproduction, evidence IDs, remediation, references, session, author.

Status semantics:

- `hypothesis` — unverified; default.
- `confirmed` — reproduced with evidence.
- `reported` — sent to the client.
- `fixed` / `accepted` / `risk` — lifecycle states.

Evidence is a JSON record with kind, label, SHA-256, size, redaction flag, and content (UTF-8 or base64). Text is redacted by default. A file larger than `max_evidence_bytes` is stored as a sidecar and marked truncated.

HTTP evidence is a request/response transcript with headers redacted. The response body is bounded; the full body is not retained by default.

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

`MCPManager` lazily starts servers. `mcp_call` is gated by `allow_mcp`, the server config, and `mcp_allowed`. Target URL arguments for MITM Studio `send`/`replay`/`fuzz` and Playwright/Chrome DevTools navigation are checked by `mcp_scope` before dispatch; `proxy_control` and `browser_open` perform the same check with flow-id resolution. A server can still do more than its advertised tool, so treat each one as a trust boundary.

## 10.1 Skills

A skill is a Markdown file with optional YAML frontmatter. `SkillRegistry` scans, in order:

1. `skills/` in the working directory
2. `.redloop/skills/`
3. `~/.config/redloop/skills/`
4. `~/.redloop/skills/`
5. the repository's built-in `skills/`

The first registration of a name wins. Only `name` and `description` enter the system prompt (`skills.index_text()`); the body is loaded by the `skill` tool on demand. `list_skills` returns the catalog without loading bodies.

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
  logs/
```

Run details are local-only in `REDLOOP_HOME/redloop.db`; the repository contains code, examples, and bundled MCP server sources only. Legacy `sessions/<id>/` files are imported into SQLite on startup when present locally.

The engagement directory is derived from `slug(engagement)` and the first 8 hex chars of the scope hash. Changing the scope creates a new engagement directory and a new finding store. This is intentional: a scope change is a new authorization.

## 12. Threat model

Assets: the operator host, the engagement data, the target systems, and the client's trust.

Adversaries:

- A confused or prompt-injected model that tries to exceed scope.
- A malicious MCP server.
- A target that redirects to an internal service.
- A model provider that logs prompts.
- An operator who runs with `--yes` in the wrong environment.

Controls:

- Scope checks in tools (not prompt).
- Manual redirect re-checks.
- Metadata/private-network guards.
- Approval gate for shell and writes.
- Evidence redaction.
- Durable audit log.
- Scope hash binding on resume.
- No destructive tools by default.

Residual risks:

- Shell is not sandboxed. Use a disposable VM/container.
- Scope cannot model application tenants or business rules.
- Redaction is best-effort.
- MCP servers are trusted code.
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

Every scope carries a registered `target_nature` (`real`, `intentionally_vuln`, or `ctf`), validated by `nature.normalize_target_nature` in `Scope` and `Config`. The Web UI requires the nature selection in the scope form; the CLI requires it in the scope JSON or via `--target-nature`. `build_system_prompt` injects a `TARGET NATURE` guidance block into every agent prompt, and the analyst role prompt explicitly selects its testing path from it: real = conservative/high-signal/auth/session/mTLS/business logic; intentionally_vuln = broad active OWASP/API coverage; ctf = objective/flag-first chains.

`tools/http.py` loads configured `client_cert`, `client_key`, and `client_key_password` (config, CLI, UI TLS tab, or per-request args) into the TLS `SSLContext` via `load_cert_chain`, so HTTPS requests through `http_request` (and active probes that route through it) support applications whose primary authentication is a client certificate/mTLS.

Confirmed impact findings (`FindingStore.confirmed_impact()`: `status == "confirmed"` and severity != `info`) are returned by `/api/chat` as `findings`, counted in progress as `confirmed_findings`, emitted as `finding/confirmed` session events, and rendered in the UI sidebar panel plus chat event cards. `tools/active.py` adds `ssti_probe` (template arithmetic/error polyglots) and `orm_probe` (filter/search/model-field side channels), with coverage properties `input.ssti` and `data.orm_leak`.
