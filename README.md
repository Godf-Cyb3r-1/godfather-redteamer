# RedLoop

**A scope-gated agent harness for authorized red-team work.**

RedLoop is a from-scratch harness in the shape of OpenCode and DeepSeek Harness: a durable session log, a model loop, a typed tool registry, permissions, subagents, and evidence. It is specialized for red teaming: every target action is checked against a written scope before the tool runs, evidence is captured with hashes, and findings live in a queryable store.

> **Authorized use only.** RedLoop is a testing tool. Use it only against systems you own or have explicit written permission to test. The scope file is not decoration; keep it accurate and keep the engagement within it. No warranty; see `LICENSE`.

---

## What makes it a harness (not a script)

| Layer | RedLoop implementation |
|---|---|
| Loop | `redloop/loop.py` — turn → step → model → tool calls → repeat |
| Prompt | `redloop/prompts.py` — role + scope + hard rules + tool guidance |
| Tools | `redloop/tools/` — typed specs, JSON Schema, guarded execution |
| Context | Durable event log, projection, bounded tool output, artifacts |
| Session | `redloop/session.py` + `events.py` — append-only JSONL |
| Safety | `redloop/scope.py` + `policy.py` — scope, approvals, rate limits |
| Extensibility | Tools, roles, MCP servers, OpenAI-compatible providers |

The two design choices that matter most:

1. **Scope is enforced in the tool layer.** `http_request`, `dns_lookup`, `port_check`, and `tls_info` call `scope.check_*` themselves. A prompt injection cannot talk its way past it.
2. **The session is an event log.** Messages are derived, so resume, replay, audit, and subagent trajectories all read the same durable facts.

---

## Quickstart

### 1. Initialize

```bash
cd redloop
python3 -m redloop init
```

This creates:

```text
redloop.json                 # model, policy, MCP config
scopes/example.scope.json    # replace targets with your authorization
mcp.example.json             # optional MCP servers
```

### 2. Open the local control panel

```bash
python3 -m redloop ui --port 8787
```

Open `http://127.0.0.1:8787/`. The UI takes the task, targets, authorization, model, parallelism, and permission toggles. It creates the scope/config internally; you do not need to hand-write a `scope.json`.

### 3. Run the offline demo (no network, no API key)

```bash
REDLOOP_HOME="${TMPDIR:-/tmp}/redloop-demo-home" \
python3 -m redloop run \
  --scope scopes/example.scope.json \
  --task "Run the offline demo" \
  --provider mock --script demo/mock_script.json \
  --yes
```

You should see a scope check, a finding written, and a `finish` summary.

### 4. Run against a model

```bash
export REDLOOP_API_KEY="..."
python3 -m redloop run \
  --scope scopes/example.scope.json \
  --task "Map the in-scope surface, then test the login flow for access-control gaps" \
  --model deepseek-chat \
  --base-url https://api.deepseek.com/v1
```

Provider examples:

```bash
# DeepSeek
--model deepseek-chat --base-url https://api.deepseek.com/v1

# OpenAI
--model gpt-4.1 --base-url https://api.openai.com/v1

# Ollama (local)
--model qwen3 --base-url http://127.0.0.1:11434/v1

# Any OpenAI-compatible gateway (opencode-go, LiteLLM, vLLM, ...)
--model <id> --base-url <gateway>/v1
```

The API key is read from `REDLOOP_API_KEY` (configurable via `api_key_env`) or `api_key_file`. It is never passed to shell children.

### Operating modes

| Mode | Behavior |
|---|---|
| `--mode recon` | Read-only: shell disabled, active methods disabled |
| `--mode engagement` | Default: shell asks, writes need `--allow-active` |
| `--mode lab` / `--mode auto` | `lab` is full environment permissions; `auto` adds planner autonomy + auto-finish |

`lab` and `auto` are for owned labs or disposable environments. The scope gate is still enforced; it does not auto-approve out-of-scope targets. `lab` leaves autonomy configurable; `auto` selects planner + auto-finish.

The `--provider mock` path exists only for deterministic tests and offline smoke runs. The real path is the same loop with an OpenAI-compatible provider, real tools, real MCP servers, and the real graph.

---

## The scope file

```json
{
  "engagement": "ACME-Q4",
  "target_nature": "real",
  "authorized_by": "Jane Doe, CISO (ticket SEC-1234)",
  "expires": "2026-12-31T23:59:59Z",
  "targets": [
    { "kind": "domain", "value": "app.example.com", "include_subdomains": true, "ports": [443] },
    { "kind": "cidr",   "value": "10.20.0.0/24", "ports": [80, 443, 8080] },
    { "kind": "ip",     "value": "203.0.113.10", "ports": [443] },
    { "kind": "url",    "value": "https://api.example.com/v1/*", "ports": [443] }
  ],
  "allowed_actions": ["recon", "http_get", "validate"],
  "forbidden_actions": ["dos", "destructive", "exfiltration"],
  "rate_limit": { "per_host_rps": 2, "max_requests": 500 },
  "allow_private_networks": true,
  "allow_metadata_endpoints": false
}
```

Semantics:

- `domain` grants the exact host, plus subdomains when `include_subdomains` is true. A trailing-dot or bracket variant is normalized. When `include_subdomains` is false, `subdomain_enum` returns only the apex without CT or wordlist lookups, and `passive_dns` skips CT subdomain expansion.
- `cidr` and `ip` require the resolved address to fall inside the range.
- `url` grants its origin and path subtree: `https://app.example.com/` covers every path on that origin, and `https://app.example.com/admin` covers `/admin` and `/admin/...` but not `/administrator`. Wildcards keep `fnmatch` semantics (`https://api.example.com/v1/*`). A domain/ip/cidr target also grants the host.
- `ports` restricts matching to those ports; omit to allow any port.
- Metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, etc.) are blocked unless `allow_metadata_endpoints` is true.
- A domain that resolves to a private address is denied unless `allow_private_networks` is true. An explicit `ip`/`cidr` target is allowed.
- Expiry is enforced on every check.
- `allowed_actions` controls `http_get`, `write`, `exploit`, etc. Active methods need both `--allow-active` and a scope action.

Check a target without touching it:

```bash
python3 -m redloop scope --scope scopes/example.scope.json https://app.example.com/login
python3 -m redloop scope --scope scopes/example.scope.json 10.20.0.5:443
```

### External engagements

The harness is not localhost-only. A scope can contain external domains, subdomains, URL patterns, and CIDRs:

```bash
python3 -m redloop scope --scope scopes/external.example.json https://app.your-authorized-domain.com/login
```

`scopes/external.example.json` is a template with a domain, a URL pattern, and a CIDR. Replace them with your written authorization; the gate rejects everything else.

Authenticated comparisons use identity profiles in `redloop.json`. Secrets are read from the environment and never returned to the model:

```json
{
  "identities": {
    "tenant_a": { "headers": { "Authorization": "Bearer ${TENANT_A_TOKEN}" } },
    "tenant_b": { "headers": { "Authorization": "Bearer ${TENANT_B_TOKEN}" } }
  }
}
```

```bash
python3 -m redloop run --mode auto --scope scopes/external.example.json \
  --task "Enumerate the external surface, crawl the app, and diff tenant A vs tenant B on the invoice endpoints"
```

External recon tools:

```text
subdomain_enum  CT logs + DNS wordlist, in-scope only
crawl           bounded same-site crawl, evidence per page
js_analyze      API paths/parameters from JavaScript
api_discover    OpenAPI, GraphQL, actuator, API versions
auth_compare    identity A vs identity B on the same request
```

Every one of these routes target traffic through `http_request`, so scope, rate limiting, evidence, graph projection, and coverage generation still apply.


---

## Commands

```text
python3 -m redloop init [dir]
python3 -m redloop run --scope <file> --task "<text>" [options]
python3 -m redloop scope --scope <file> [target]
python3 -m redloop findings list --scope <file> [--severity ...] [--status ...]
python3 -m redloop findings show --scope <file> --id <id>
python3 -m redloop findings stats --scope <file>
python3 -m redloop findings export --scope <file> --out findings.json
python3 -m redloop report --scope <file> --out report.md
python3 -m redloop report --scope <file> --format html --out report.html
python3 -m redloop report --scope <file> --format latex --out report.tex
python3 -m redloop graph stats --scope <file>
python3 -m redloop graph rebuild --scope <file> [--reset]
python3 -m redloop graph nodes --scope <file> [--type Finding] [--query ...]
python3 -m redloop graph edges --scope <file> [--type RETURNS]
python3 -m redloop graph show --scope <file> --id <node-id>
python3 -m redloop graph neighbors --scope <file> --id <node-id> --depth 2
python3 -m redloop graph path --scope <file> --src <node-id> --dst <node-id>
python3 -m redloop graph export --scope <file> --out graph.json
python3 -m redloop coverage generate --scope <file>
python3 -m redloop coverage summary --scope <file>
python3 -m redloop coverage gaps --scope <file>
python3 -m redloop coverage list --scope <file> --status open
python3 -m redloop coverage analyze --scope <file> --t 2
python3 -m redloop coverage update --scope <file> --id <obl> --status covered --evidence <ev>
python3 -m redloop coverage analyze --scope <file> --t 2
python3 -m redloop context stats --scope <file>
python3 -m redloop context bundles --scope <file>
python3 -m redloop context show --scope <file> --id <bundle-id>
python3 -m redloop plan next --scope <file>
python3 -m redloop plan stats --scope <file>
python3 -m redloop plan attempts --scope <file>
python3 -m redloop chain list --scope <file>
python3 -m redloop serve --scope <file> [--host 127.0.0.1] [--port 8787]
python3 -m redloop sessions list
python3 -m redloop sessions replay <id>
python3 -m redloop sessions export <id> --out session.json
python3 -m redloop mcp list
python3 -m redloop mcp tools <server>
python3 -m redloop mcp call <server> <tool> --args '{"key":"value"}'
```

Useful `run` flags:

| Flag | Meaning |
|---|---|
| `--role lead\|recon\|analyst\|exploit\|validator\|reporter` | Specialist prompt and tool scope |
| `--yes` | Auto-approve every `ask` decision |
| `--non-interactive` | Deny every `ask` decision |
| `--read-only` | Disable shell and active testing |
| `--allow-active` | Permit POST/PUT/PATCH/DELETE within an `exploit` scope |
| `--allow-shell-network` | Allow shell commands that mention in-scope targets (otherwise use `http_request`) |
| `--allow-mcp` | Enable configured MCP tools |
| `--no-auto-knowledge` | Disable automatic graphicle ingestion |
| `--until-coverage` | Repeat autonomous turns until no actionable coverage gaps remain |
| `--max-cycles <n>` | Continuous-mode cycle cap |
| `--max-wall-minutes <n>` | Continuous-mode wall-clock cap |
| `--cycle-turns <n>` | Per-cycle step budget in continuous mode |
| `--cycle-sleep <seconds>` | Delay between continuous cycles |
| `--mcp-config <file>` | Load MCP servers from a JSON file |
| `--resume <session-id>` | Continue a durable session |
| `--max-turns <n>` | Step budget |
| `--mode recon\|engagement\|lab\|auto` | `recon` read-only; `engagement` approvals; `lab` full permissions; `auto` = lab + planner |
| `--context-mode full\|recent\|dag_rag` | Context compilation strategy |
| `--context-budget <tokens>` | Per-step context budget |
| `--autonomy llm\|hybrid\|planner` | Who chooses the next tool; `auto` defaults to `planner`, `lab` respects config |

`target_nature` is required and must be one of `real`, `intentionally_vuln`, or `ctf`. It drives target-specific testing paths: conservative/high-signal for real apps, broad active coverage for intentionally vulnerable labs, and objective/flag-first chains for CTFs. On the CLI you can pass `--target-nature real|intentionally_vuln|ctf`; the Web UI requires the same selection.

`--yes` is convenient in a disposable lab. It is a bad default on a production engagement.

---

## Web control panel

`python3 -m redloop ui` starts a loopback-only chat workspace. The main view streams the agent's reasoning, planner messages, tool calls/results, cycle progress, and findings; a gear panel renders all settings dynamically. The form includes:

- task and targets (domain, IP, CIDR, or URL)
- engagement name, authorizing party, expiry, role
- model, base URL, write-only API key, temperature, max tokens, max turns
- mode, autonomy, parallel workers, planner batch, subagent depth
- active/write testing, MCP, installs, red-team, until-coverage, auto-knowledge, shell-network, read-only
- max cycles, wall-clock minutes, cycle turns, MCP config path, identities JSON

It stores the run's scope, config, status, and log in the local SQLite run store (`REDLOOP_HOME/redloop.db`), launches the normal `redloop run` process, and streams its session events. Short-lived launch files are written under `REDLOOP_HOME/runtime/ui-runs/<id>/` and removed when the run exits; no run details are stored in the repository. Settings live in the gear sheet (Engagement, Model, Execution, Permissions tabs); the chat keeps the task/composer. The sidebar lists sessions with a filter box (task text, role, or session ID): click one to read its history, then **Continue session** to resume it, or **+ new** to start clean. Selecting a session hydrates its stored scope/authorization into the composer and settings, so continuing does not ask for the target again. `redloop sessions show <id>` now prints the stored scope summary too.

Confirmed impact findings (status `confirmed`, severity not `info`) are exposed by `/api/chat` as `findings` and rendered in the UI sidebar **Confirmed Impact Findings** panel and as event cards.

**Everything goes to the agent — there is no intent classifier and no canned reply layer.** The UI sends the composer message straight to `/api/run`, where the lead agent receives the raw text with its normal tools, campaign, and context and decides what to do. A greeting, a question, a request to start or stop, or a detailed objective is not routed by keyword lists. Explicit slash commands are the only direct commands: `/btw <note>`, `/learn <lesson>`, and `/stop`.

The message-only API `/api/ask` and `/api/ask/stream` (and `redloop ask "..."`) call the read-only agent with an engagement dossier built from `findings.db`, `coverage.db`, `campaign.db`, the graph, evidence, recent tool calls, and recent agent messages. The dossier includes **tested** subdomains vs **discovered but not tested**, host/endpoint/parameter inventories, request counts, status mixes, findings, open obligations, campaign tasks, and report paths. With no session selected the model is told no session is attached and still answers the raw message itself. No tools are exposed and no target traffic is sent. `redloop run --task "..."` always runs the agent; `--force-run` is accepted only as a deprecated compatibility flag.

Model output streams token-by-token. For message-only calls `/api/ask/stream` emits SSE deltas; for agent runs `assistant/delta` events stream the live bubble from the session log and the final `assistant/message` replaces it. `OpenAICompatProvider.stream` assembles content, reasoning, and tool-call argument deltas, and falls back to a normal JSON response if a provider ignores `stream`.

`/btw <note>` is answered **in parallel** by the read-only agent — it is never queued behind the running agent and never writes to `inbox.jsonl`. It streams its answer into the chat while the main run continues, and works while a run is stopped or active. Messages sent while a run is active are also answered in parallel by the same model call. The scope gate still applies; the UI cannot create authorization.

### Live worker feed and parallel answers

Delegated workers run in child sessions. `/api/chat` merges the selected session's event log with every descendant worker session, annotating each event with `session_id`, `session_role`, `session_task`, and `is_child`; the UI renders the merge chronologically and labels worker messages/tools with their role and session. Streaming deltas from multiple workers are keyed per session so they do not collide. This is what shows live worker progress while the lead is waiting on `campaign_delegate`/`spawn_workers`.

`/api/ask/stream` streams a parallel model answer over SSE; the UI keeps a live markdown bubble and skips event polling only while that answer is streaming, then refreshes from `chat.jsonl` and the merged event log.

The Model tab has provider presets (OpenCode Go / DeepSeek) and a **Test connection** button. The UI preflights the provider before launch, so an invalid or stale key returns a clear error instead of starting a failed run. If `~/.config/redloop/provider_key` exists, the UI defaults to the working OpenCode Go endpoint/model and that key file.

### Stealth / low-observability mode (beta)

Toggle **Stealth mode (low-observability / DFIR-aware traffic)** in Settings → Permissions, or run with `--stealth`. It shapes RedLoop's own outbound behavior to reduce accidental detection signals:

- **Serialized workers**: system-health worker capacity is capped at 1, so planner batches, `spawn_workers`, and `campaign_delegate(task_ids=...)` run one target-touching worker at a time instead of bursting in parallel.
- **Jittered pacing**: every `recon`/`active` tool call waits a randomized interval (`0.08–0.35 s` default, configurable in Settings → Permissions or with `--stealth-min-delay`/`--stealth-max-delay`), and each HTTP hop waits again; redirects and proxy sends are paced separately.
- **Consistent browser-like headers**: `http_request` and `proxy_control send/replay` replace the default `redloop/0.1` User-Agent with a coherent browser header profile (`User-Agent`, `Accept`, `Accept-Language`, `Sec-Fetch-*`, `Upgrade-Insecure-Requests`) and honor caller-supplied headers.
- **Scope unchanged**: the scope gate, rate limiter, evidence capture, and policy approvals still apply.

The mode shapes RedLoop's own traffic and concurrency. It does not alter target-side logs, and no client-side toggle can guarantee that traffic is untraceable — treat it as reducing obvious tool-generated anomalies, not as an anonymity layer.

### Local trace cleanup (opt-in)

Settings → Permissions → **Remove local RedLoop traces after confirmed finding** toggles this on/off (off by default). On the CLI use `--cleanup-traces` to enable or `--no-cleanup-traces` to disable. It runs after a session finishes. It fires only when the engagement has a confirmed non-info finding and deletes RedLoop's own local trace rows from `REDLOOP_HOME/redloop.db`:

- session event log rows, chat rows, inbox rows
- session artifact rows (full tool output, tracebacks)
- the current UI run's stored log

It keeps the session metadata row, findings, evidence, reports, and every target-side log untouched. Cleanup is scoped to the local SQLite store under `REDLOOP_HOME`; a legacy `run.log` file outside `REDLOOP_HOME/ui-runs` is never touched.

### Target trace and log cleanup (opt-in)

Settings → Permissions → **Remove target traces and logs after confirmed finding** (off by default) adds cleanup guidance to the system prompt. On the CLI use `--cleanup-target-traces` / `--no-cleanup-target-traces`. There is no dedicated cleanup tool: the agent inspects the target and its recorded findings, then uses its existing tools intelligently — `http_request` / `proxy_control` for log-clearing endpoints or uploaded artifacts, and `shell` / `instabox_shell` for target-side log truncation, temp files, webshells, or test accounts. The agent adapts the cleanup to the target and verifies each action.

### Client certificate / mTLS primary authentication

Applications that authenticate primarily with a client certificate are supported by `http_request` and active probes that route through it. Configure in `redloop.json`:

```json
"client_cert": "/path/to/client.pem",
"client_key": "/path/to/client.key",
"client_key_password": ""
```

Or pass `--client-cert`, `--client-key`, `--client-key-password` to `redloop run`, or fill the **TLS / Cert Auth** tab in the Web UI. The certificate/key are presented on HTTPS connections (`verify_tls` still controls server-certificate verification). `http_request` also accepts per-request `client_cert` / `client_key` / `client_key_password` overrides.

## Tools

| Tool | Action | What it does |
|---|---|---|
| `scope_status` | local | Authorization boundary, allowed actions, request budget |
| `session_info` | local | Session id, role, parent, engagement dir |
| `list_tools` | local | Tools available to this agent |
| `http_request` | http | Scope-checked HTTP(S), mTLS client-certificate auth, redirect re-checks, rate limit, evidence capture |
| `dns_lookup` | recon | Resolve a host; scope re-checked after resolution |
| `port_check` | recon | Bounded TCP connect scan (max 200 ports) |
| `tls_info` | recon | Certificate, issuer, SAN, cipher, validity |
| `subdomain_enum` | recon | CT logs + bounded DNS wordlist; only in-scope hosts |
| `crawl` | recon | Bounded same-site crawl; discovers links and records evidence |
| `js_analyze` | recon | Extract API paths, URLs, and parameter names from JavaScript |
| `auth_compare` | recon | Same request as two configured identities; diff status/length/JSON keys |
| `auth_matrix` | recon | All configured identity pairs on one URL; authorization matrix |
| `input_probe` / `mass_assignment_probe` | http | Marker payload and privilege-field differentials with evidence |
| `ssti_probe` / `orm_probe` | http | Template-evaluation and ORM/model-field side-channel probes with evidence |
| `id_enumerate` | http | Fetch a URL template across an ID range, compare responses, and surface objective/flag-like hits |
| `state_probe` / `ssrf_probe` / `xxe_probe` / `upload_probe` / `deserialization_probe` | http | Replay/race, SSRF, XXE, upload, and serialized-marker differentials |
| `openapi_ingest` / `graphql_introspect` / `websocket_probe` | recon | Schema/state/type intake and WebSocket handshake |
| `fsm_infer` / `fsm_probe` | local/http | Infer object workflows and execute transitions out of order |
| `csrf_probe` / `session_fixation_probe` / `oauth_redirect_probe` / `mfa_probe` / `sso_probe` | local/http | CSRF, session, OAuth redirect, OTP, and SAML flow probes |
| `chain_analysis` / `chain_execute` | local/http | Rank attack chains, then execute one step by step with evidence and stop conditions |
| `js_sourcemap` / `http2_probe` / `apk_analyze` / `cloud_bucket_probe` / `passive_dns` | recon/local | Source maps, HTTP/2, APK, bucket, and passive-DNS surface |
| `knowledge_ingest` | local | Store graphicle source evidence as a Knowledge node |
| `spawn_workers` | subagent | Run up to `parallel_workers` specialist children concurrently |
| `tool_status` / `tool_plan` / `tool_ensure` | local/shell | Detect, plan, and dynamically install CLI tools |
| `sandbox_backends` / `sandboxed_shell` | local/shell | InstaBox, bubblewrap, firejail, or Docker execution |
| `instabox_shell` | shell | Run a command on a configured InstaBox machine (no local Docker needed) |
| `browser_open` / `browser_action` / `proxy_control` | recon | Playwright/Chrome DevTools + MITM Studio |
| `shell` | shell | Local shell command; approval by default |
| `capture_evidence` | evidence | Text/HTTP/file capture with SHA-256 and redaction |
| `list_evidence` / `read_evidence` | evidence | Inspect the evidence store |
| `record_finding` | findings | Create/dedupe a finding (severity, status, evidence) |
| `list_findings` / `get_finding` / `update_finding` / `finding_stats` | findings | Query and update findings |
| `spawn_subagent` | subagent | Specialist child with a narrower tool set |
| `skill` / `list_skills` | local | Load a skill's full instructions on demand |
| `list_obligations` / `next_obligations` / `update_obligation` / `coverage_stats` / `coverage_audit` | coverage | Query, audit, and update the coverage frontier |
| `proof_frame` | evidence | Annotated screenshot proof with redaction boxes |
| `mcp_list_tools` / `mcp_call` | mcp | Reach configured MCP servers, gated by allowlists |
| `next_actions` / `plan_stats` | local | VOI-ranked planner actions and attempt ledger |
| `knowledge_recall` / `knowledge_chain` / `knowledge_neighbors` | local | Graphicle source evidence, chain paths, and neighbors |
| `skills_plan` | local | Skills-picker phased skill plan |
| `tools_recommend` / `tools_check` | local | Tool-enforcer capability and install checks |
| `finish` | local | End the run with a summary |

Tool output is bounded and the full text is saved as a session artifact. The model sees a head/tail preview, not an unbounded dump.

---

## Safety model

RedLoop is deliberately conservative:

- **Scope gate in the tool**, not only the prompt.
- **Approval** for shell and (by default) write requests; `--read-only` removes both.
- **Rate limits** per host and per engagement.
- **Redirect checks** on every hop, so an in-scope URL cannot bounce to an out-of-scope host.
- **Metadata and private-network guards** by default.
- **Evidence redaction** for `Authorization`, `Cookie`, `Set-Cookie`, API keys, tokens, passwords, and private keys. Raw capture is opt-in via config.
- **No destructive defaults**: no DoS, persistence, lateral movement, or exfiltration tools ship with the harness.
- **Durable audit log**: every model message, tool call, policy outcome, and result is in the session JSONL.

Limits you should know:

- `shell` runs with the operator's OS authority. The policy asks; it is not an OS sandbox. Run RedLoop in a disposable VM/container for untrusted targets. **A shell command can reach the network outside the scope gate**; `--yes` plus `shell_mode=allow` is effectively an unscoped shell.
- Evidence redaction is best-effort. Review before sharing.
- MCP servers run as separate processes with their own permissions. Allowlist them and read their code. **MCP tools are not automatically scope-checked.**
- Scope matching is host/URL based; it cannot understand an application's tenant model. Human judgment still owns authorization.

---

## World graph

Every live session projects its observations into its own SQLite property graph at `engagements/<slug>-<hash8>/<session-id>/graph.db` (subagent children share their parent session's graph). The event log remains the source of truth; the graph is a derived view that can be rebuilt.

Nodes include `Engagement`, `ScopeTarget`, `Session`, `Host`, `IP`, `Service`, `Endpoint`, `Parameter`, `Certificate`, `Observation`, `Evidence`, `Finding`, and `Asset`.

Edges include `COVERS`, `HAS_SESSION`, `HAS_SERVICE`, `HAS_ENDPOINT`, `HAS_PARAMETER`, `RESOLVES_TO`, `EXPOSES`, `PRESENTS`, `RETURNS`, `SUPPORTED_BY`, `AFFECTS`, `SPAWNED`, `PRODUCED`, `USED_MCP`, and `REFERENCES`.

Projection is automatic after:

- `http_request` → host, service, endpoint, parameters, observation, evidence, in-scope links
- `dns_lookup` → host and IP nodes, `RESOLVES_TO`
- `port_check` → open services, `EXPOSES`
- `tls_info` → certificate, `PRESENTS`
- `capture_evidence` → evidence node
- `record_finding`/`update_finding` → finding node, `AFFECTS`, evidence links
- `spawn_subagent` → child session, `SPAWNED`
- `mcp_call` → MCP observation

Inspect it:

```bash
python3 -m redloop graph stats --scope scopes/example.scope.json
python3 -m redloop graph nodes --scope scopes/example.scope.json --type Endpoint
python3 -m redloop graph show --scope scopes/example.scope.json --id host:example.com
python3 -m redloop graph path --scope scopes/example.scope.json \
  --src finding:find_... --dst host:example.com
```

Rebuild after changing the projector or resuming an old session:

```bash
python3 -m redloop graph rebuild --scope scopes/example.scope.json --reset
```

Node IDs are canonical (`host:example.com`, `endpoint:GET:example.com:/login`, `service:example.com:443/tcp`), so repeated observations merge instead of duplicating.

---

## Coverage obligations

The graph is not the deliverable; **coverage is**. For every observed endpoint, parameter, service, and host, the harness generates test obligations such as:

- `authz.object` — can another principal/tenant read or mutate this object?
- `authz.field` — does the response expose fields the caller should not see?
- `tenant.isolation` — does an object from tenant B work with tenant A's session?
- `input.mass_assignment` — can `role`, `tenant_id`, `owner_id`, `price`, `status` be injected?
- `input.injection` — does this parameter reach a sink in its actual context?
- `state.idempotency` / `race.condition` / `business.invariant` — writes, replays, and conservation
- `cache.deception` / `data.exposure` / `http.method` — read-side and protocol gaps
- `transport.tls` / `recon.coverage` — infrastructure and surface completeness

Obligations are persisted in `coverage.db`, deduplicated by a stable fingerprint, and ranked by priority. They are generated automatically after tool results and injected into the next model step as a coverage update.

Identity-dependent obligations (`authz.field`, `authz.function`, `tenant.isolation`) are only generated when identities are configured; without identities they are untestable noise. Literal object-ID paths are collapsed into one endpoint family (`/profile/{id}`) so guessed URLs do not multiply the frontier. A `404`/`400` GET no longer counts as `data.exposure` or `cache.deception` coverage; it closes that endpoint family as `na`. `405` does count as `http.method` coverage.

```bash
python3 -m redloop coverage generate --scope scopes/example.scope.json
python3 -m redloop coverage summary --scope scopes/example.scope.json
python3 -m redloop coverage gaps --scope scopes/example.scope.json
python3 -m redloop coverage list --scope scopes/example.scope.json --status open
python3 -m redloop coverage update --scope scopes/example.scope.json \
  --id obl_... --status covered --evidence ev_...
```

Statuses: `open`, `running`, `covered`, `blocked`, `inconclusive`, `na`. The model can call `next_obligations` to pick the highest-value test and `update_obligation` to record the outcome.

### Algorithmic gap analysis

Property obligations are one view. `coverage analyze` builds **pairwise (t-wise) requirements** over the observed surface:

```text
principal × tenant × ownership × method × content_type
```

It diffs those requirements against obligations whose status is `covered`/`na`, reports per-dimension ratios, and lists uncovered tuples and endpoints with no observation. This is set arithmetic over observed dimensions, not an agent guess and not the property checklist.

```bash
python3 -m redloop coverage analyze --scope <file> --t 2
```

The output includes `requirements`, `covered`, `gaps`, `coverage_ratio`, `by_dimension`, `gap_items`, and `surface_gaps`.

---

## Context management: DAG + RAG

Long engagements cannot resend the whole transcript. RedLoop compiles a context bundle for every model step:

1. **Recent window** — the last N messages, with tool-call/result pairing preserved.
2. **BM25 retrieval** — the objective, current obligations, and last user message query historical events, graph nodes, and obligations. Deterministic, stdlib-only, no embedding service.
3. **Graph slice** — one-hop neighbors of the current frontier subjects (endpoints, hosts, services, observations).
4. **Coverage frontier** — the highest-priority open obligations with their test hints.
5. **Provenance DAG** — retrieved sources and the bundle note are persisted as `context_nodes` with `SUMMARIZES`/`DERIVES_FROM` edges, so every compiled prompt is auditable and rebuildable.
6. **Budget** — system prompt + tool schemas are reserved first; the note is capped, then the oldest messages are dropped, then content is truncated. The current task and last step survive.

Modes:

```bash
--context-mode dag_rag   # default: graph + retrieval + budget
--context-mode recent    # last N messages only
--context-mode full      # full transcript (fallback)
--context-budget 24000   # token budget
```

Inspect what the model actually saw:

```bash
python3 -m redloop context stats --scope <file>
python3 -m redloop context bundles --scope <file> --limit 10
python3 -m redloop context show --scope <file> --id <bundle-id>
```

---

## Campaign orchestration

The top-level role is **`lead`**. The lead owns a persisted campaign plan; specialists are children, not the top-level agent. Tasks carry phase labels for organization only — there is no ordering gate, and open tasks from every phase are available at any time:

```text
recon · surface · test · validate · report   (labels, not gates)
```

- **recon**: passive DNS/subdomains, host resolution, root crawl, TLS/ports.
- **surface**: headless browser/network capture, API/OpenAPI/JS discovery, endpoint/parameter inventory.
- **test**: hypothesis-driven probes and exploitation with evidence.
- **validate**: independent reproduction of every non-info finding.
- **report**: write from validated findings and documented blockers only.

Recon and testing can be interleaved: the planner/campaign queue returns open tasks across all phases (`next_tasks`), and coverage-generated test tasks are selectable while recon is still running.

The campaign is stored in `<engagement>/campaign.db`. The lead uses:

```bash
campaign_status
campaign_next {"limit": 5}
campaign_delegate {"task_id": "...", "max_turns": 16}
campaign_delegate {"task_ids": ["...", "..."], "max_turns": 16}   # resource-aware parallel workers
campaign_update {"task_id": "...", "status": "done|blocked|skipped|pending", "result": "...", "evidence": ["ev_..."]}
campaign_plan
```

No phase gate or workflow gate blocks execution. `skills_plan`/`skill` and `workflow_plan` are optional planning helpers; `workflow_plan` records a `workflow/plan` event when used. `finish` is never blocked by remaining campaign tasks. Each delegated task includes an objective, target, acceptance criteria, and a required WHAT/HOW/WHY/EVIDENCE/GAPS return. The lead can mark a task blocked with the exact missing capability and continue.

The reporter task calls `write_report` (`md`, `html`, or `latex`) and writes to `<engagement>/reports/` by default. Continuous mode stops on `campaign_complete` when all phases and the report are done, or on the usual wall-clock/cycle/no-progress limits.

The planner still ranks coverage obligations for the test phase, but coverage is now an **audit layer**, not the campaign driver. Untestable identity obligations are not generated without configured identities, and object-ID path variants are collapsed into one endpoint family.

## Master orchestration and resource-aware workers

The lead (orchestrator) does not fan out blindly. It runs a master planning step before parallel work:

```text
health_check  -> live CPU load, memory, disk, active workers, host health, MCP sessions, safe capacity
master_plan   -> decision: execute | delegate | plan | wait | finish
```

- `execute` returns the highest-VOI direct tool actions, capped by current worker capacity.
- `delegate` returns the next campaign tasks, capped by current capacity; pass them as `campaign_delegate(task_ids=[...])` or `spawn_workers(tasks=[...])`.
- `plan` means no executable action remains (needs planning/judgment); `wait` means capacity is saturated/critical; `finish` closes the campaign.
- In `autonomy=planner`, the loop runs `master_plan` automatically each step and executes the decision through the scheduler instead of a fixed batch.

**Resource checks decide worker additions.** `exec/resources.py` samples CPU load per core, available memory (`/proc/meminfo`), free disk, and active workers. Capacity is recomputed before every Scheduler submission and every worker wave:

| Health signal | Effect |
|---|---|
| load/core ≥ 1.5, memory < 256 MB, or disk < 200 MB | critical → 1 worker total |
| load/core ≥ 0.9 or memory < 512 MB | throttled → reduced slots |
| load/core ≥ 0.6 or memory < 1 GB | guarded → one fewer slot |
| healthy | up to `parallel_workers` (hard cap `max_parallel_workers`) |
| active workers already fill capacity | saturated → new work deferred |

`Scheduler` (planner direct actions) and `spawn_workers` / `campaign_delegate(task_ids=...)` (specialist delegations) both reserve capacity in waves. Tasks that do not fit are returned as `deferred` with the health reason instead of being launched; the orchestrator re-checks health before retrying them. `system/health` and `master/plan` events record every decision in the session log.

**Shared tool sessions.** One `MCPManager` and one `MCPClient` per MCP server are shared by the lead and all workers for the entire run. Client creation and first start are lock-protected, so concurrent workers reuse the same running browser/proxy/knowledge session instead of spawning duplicates. `health_check` reports running MCP sessions, PIDs, and call/error counters.

## Learning and host hygiene

RedLoop keeps a persistent lesson store at `<REDLOOP_HOME>/lessons.db`. It is seeded with general lessons and grows from:

- tool failures (invalid arguments, scope denials, unresolved DNS, workflow/campaign gate errors)
- delegation QA gaps
- operator feedback via `/learn <lesson>` in the UI or the `record_lesson` tool

Every agent prompt includes `[LEARNED LESSONS]` with lesson IDs. `workflow_plan` must cite at least one applicable lesson ID in its `lessons` field before the plan is accepted. The lesson IDs are also part of the `workflow/plan` session event, so the plan shows what was learned and applied. Resumed sessions replay the last recorded plan from the event log, so the workflow gate does not force a repeated skills review after an interruption.

Host discovery is normalized before probing:

- `subdomain_enum` and `passive_dns` strip mailboxes, URLs, wildcards, and MX-only names; dedupe; scope-check; and return `rejected`/`mx_only` lists.
- `host_triage` normalizes a discovered list, resolves every in-scope candidate (up to `max_hosts`, default 300), and returns `accepted`, `rejected`, `resolved`, `unresolved`, `deferred`, plus `addresses` for the first 20 resolved hosts and per-category counts. The result stays compact so it is not truncated.
- Unresolved hosts are recorded with the reason; in-scope internal/corp-looking hosts are never silently skipped.
- The chat dossier filters mailbox/MX entries from the asset inventory as well.

Example operator feedback:

```text
/learn Normalize discovered hosts before probing and resolve every in-scope candidate.
/learn Never skip an in-scope host because it looks internal or corporate; confirm alive or mark unresolved.
```

## Autonomous planner (Phase 3)

`--autonomy planner` (default in `--mode auto`) runs the coverage loop without asking the LLM to pick obvious tools:

```text
coverage gaps
  -> VOI score (impact, subject fan-out, cost, risk, recent attempts)
  -> capability contract match (preconditions + exact args)
  -> merge duplicate requests (one auth_compare covers object/field/tenant)
  -> health-aware parallel scheduler (per-host limit, circuit breaker)
  -> tool execution through policy + scope
  -> coverage status update + attempt ledger
  -> repeat; auto-finish when no executable action remains
```

Capability contracts currently cover:

- `auth_compare` for `authz.object`, `authz.field`, `authz.function`, `tenant.isolation`
- `http_request` GET/HEAD for `data.exposure`, `http.method`
- `tls_info` for `transport.tls`
- `subdomain_enum`, `port_check` for `recon.coverage`

Properties that need identity semantics, payloads, state transitions, or business context are marked **deferred** and handed to the LLM; `--autonomy hybrid` puts the planner suggestions in the prompt, `--autonomy llm` disables planning.

```bash
python3 -m redloop run --mode auto --autonomy planner ...
python3 -m redloop plan next --scope <file>
python3 -m redloop plan stats --scope <file>
python3 -m redloop plan attempts --scope <file>
```

Coverage contexts are identity-aware. With `identities` configured, `authz.object` and `tenant.isolation` are generated per identity pair and per tenant pair, not as a single generic obligation.

### MCP integration

When MCP is enabled, the planner/agent gets wrappers around the local servers:

- `knowledge_recall`, `knowledge_chain`, `knowledge_neighbors` → **graphicle** source evidence, shortest paths, neighbors
- `skills_plan` → **skills-picker** phased plan and cards to load
- `tools_recommend`, `tools_check` → **tool-enforcer** external tool mapping and installation checks

These are allowlisted through `mcp_allowed`; the wrappers never bypass it.

---

## P1 additions

### Chain engine

`redloop chain list --scope <file>` composes findings into ranked paths:

```text
info_leak -> object_id -> data
object_id -> data
```

Each chain has an impact score, confidence, targets, finding IDs, and evidence IDs. Edges are usable only when both findings exist; the search is A* over capability names (`info_leak`, `object_id`, `auth_bypass`, `ssrf`, `file_read`, `token`, `write`, `admin`, `rce`, `ato`, `data`).

Privileged `Role` nodes discovered from responses become `role_discovery` enablers. `knowledge_ingest` stores graphicle recall as `Knowledge` nodes; matching knowledge IDs are attached to the chain as supporting evidence.

### Schema intake

```bash
openapi_ingest {"url": "https://app.example.com/openapi.json"}
openapi_ingest {"path": "specs/openapi.json", "base_url": "https://app.example.com"}
graphql_introspect {"url": "https://app.example.com/graphql"}
websocket_probe {"url": "wss://app.example.com/socket"}
```

OpenAPI ingestion creates endpoints, query/body parameters, object types, and state actions (`create`, `invite`, `accept`, `transfer`, `delete`, ...). GraphQL introspection creates type/field nodes. WebSocket probing performs a scoped handshake and reports the upgrade response.

### Active probes

```bash
input_probe {"url": "...?q=1", "parameter": "q", "location": "query"}
mass_assignment_probe {"url": "https://app.example.com/api/users/1", "method": "PATCH"}
state_probe {"url": "https://app.example.com/api/invites", "method": "POST", "replays": 2, "concurrent": 2}
ssrf_probe {"url": "...?url=1", "parameter": "url"}
xxe_probe {"url": "https://app.example.com/api/import"}
upload_probe {"url": "https://app.example.com/api/avatar"}
deserialization_probe {"url": "https://app.example.com/api/session"}
```

`input_probe` sends a baseline and marker payloads, then reports reflection, status/length deltas, error markers, and evidence. `mass_assignment_probe` sends privilege/billing fields to a write endpoint. `state_probe` replays and races a state-changing request. `ssrf_probe` tests localhost/metadata/file candidates; `xxe_probe` sends an external-entity marker; `upload_probe` uploads a benign SVG/HTML marker; `deserialization_probe` sends language-specific serialized markers without a gadget chain.

All are active HTTP actions and require `--allow-active` (or `auto`).

### Observation signals

Tool results now produce compact blackboard signals (`authorization_differential`, `active_differential`, `data_exposure_candidate`, `high_value_surface`, `blocked`). The planner boosts obligations related to a signal, and the context compiler shows the top signals to the LLM. Step-by-step coverage injection is off by default; the LLM sees a compact blackboard and decides, instead of being told every move.

### Continuous coverage mode

`--until-coverage` turns the single bounded loop into a coverage driver:

```bash
python3 -m redloop run \
  --scope scopes/target.scope.json \
  --task "Close the in-scope web/API coverage frontier" \
  --mode auto --until-coverage --max-cycles 25 --max-wall-minutes 120
```

After each cycle it regenerates obligations from the graph, compares the frontier, and starts another turn while actionable open/inconclusive obligations remain. It is intentionally **not** an unbounded daemon. It stops on:

- `campaign_complete` — all campaign phases, validations, and the report are done
- `coverage_complete` — no actionable gaps left (non-campaign runs)
- `blocked_remaining` — only blocked obligations remain; human input needed (non-campaign runs)
- `no_obligations` — nothing was generated to test; seed the graph first (non-campaign runs)
- `no_progress` — two cycles without closing a gap or advancing a campaign task
- `scope_expired`, `max_wall_time`, `max_cycles`, `provider_error`

In a lead campaign, each cycle prompts with `campaign.continuation_prompt()` (phase label, open tasks), and cycle events include `phase`, `tasks_done`, and `tasks_open`. Coverage stop checks are deferred to the campaign so a closed coverage frontier cannot end the run before recon/surface/validation/report tasks are done. The report is written as `continuous/cycle`, `campaign/state`, and `continuous/end` session events. Use `--cycle-sleep` to be gentle on the target.

### State machines and auth flows

`reason/fsm.py` infers object workflows from OpenAPI `TRANSITIONS_TO` edges and observed action paths. `fsm_probe` executes the later transitions first, compares status/error markers, and records evidence; `out_of_order_accepted` is a hypothesis, not a finding.

```bash
fsm_infer {}
fsm_probe {"url": "https://app.example.com/orders/1/approve", "object_name": "Order", "limit": 4}
```

`tools/state.py` adds the auth-flow layer:

```bash
csrf_probe {"url": "https://app.example.com/login", "submit_url": "https://app.example.com/login", "method": "POST"}
session_fixation_probe {"url": "https://app.example.com/me", "identity": "alice", "check_url": "https://app.example.com/me"}
oauth_redirect_probe {"url": "https://app.example.com/oauth/authorize"}
mfa_probe {"url": "https://app.example.com/mfa/verify", "valid_code": "123456"}
sso_probe {"url": "https://app.example.com/saml/metadata", "metadata_url": "https://app.example.com/saml/metadata"}
```

`csrf_probe` extracts a form/meta token and compares a form-encoded submit with and without it. `session_fixation_probe` learns the session cookie, plants an attacker-chosen value, logs in with a configured identity recipe, and checks whether the planted value survives. `oauth_redirect_probe` tries host, userinfo, suffix, and scheme-relative redirect variants. `mfa_probe` sends empty/placeholder codes and can replay a valid code. `sso_probe` reads metadata and submits an unsigned marker assertion to the ACS to test signature enforcement. All are scope-checked and write methods require active mode.

### Tool routing and workflow

The prompt now enforces a routing table instead of leaving tool choice to chance:

- Target HTTP -> `http_request` (never `shell`/`curl`)
- Form login -> `http_request` with `body_format: "form"`
- Identity diffs -> `auth_compare` / `auth_matrix` (login recipes are bootstrapped automatically)
- ID/object sweeps -> `id_enumerate`
- Remote CLI -> `instabox_shell`; local analysis -> `shell`
- Evidence -> `capture_evidence`; finding -> `record_finding`

Every exploit cycle is expected to follow: objective -> one hypothesis -> smallest test -> evidence -> finding or explicit kill -> validation -> next action. The planner also falls back to `id_enumerate` for object-ID obligations when only one identity is configured.

InstaBox is configured as a sandbox backend without Docker:

```json
"instabox": {
  "python": "/path/to/instabox-pool-mcp/.venv/bin/python",
  "accounts_file": "/path/to/accounts.json",
  "machine": "box-name"
}
```

`instabox_shell` drives that machine directly. The bridge passes an integer timeout because the current InstaBox MCP wrapper sends a float that the API rejects.

### Identity sessions and closure discipline

Authorization tests can now bootstrap a real login session from an identity's `login` recipe (`url`, `method`, `body`, `form`, `headers`) and reuse its cookies for `auth_compare` / `auth_matrix`. `http_request` accepts `body_format: "form"` for form-encoded logins.

Generic effectiveness rules now apply to every target:

- Static assets and non-dynamic pages no longer generate authorization/tenant obligations; this keeps the coverage frontier meaningful.
- `id_enumerate` walks an ID range/list, records evidence, and surfaces flag/objective-like matches.
- Every tool result is scanned for `FLAG{...}` / `CTF{...}` / `SECRET{...}` and emits an `objective_candidate` signal.
- Exploit/validator `finish` is blocked when evidence exists but no finding was recorded; `force: true` plus a reason overrides it.
- Shell commands mentioning an in-scope target are denied unless `--allow-shell-network` is set, so target traffic stays on the scope/evidence path.

### Chain execution

`chain_execute` takes a ranked chain and executes each step with the same policy and scope checks as a manual call. It maps capabilities to defensible actions (`object_id`/`auth_bypass` -> `auth_matrix` when identities exist, `write` -> `state_probe`, read-only capabilities -> `http_request`), captures evidence per step, and stops on policy denial or an error budget. `redloop chain execute --scope <file> --index 0` exposes the same executor from the CLI.

### Automatic knowledge ingestion

When MCP is enabled and graphicle is allowlisted, `integrations/knowledge.py` automatically recalls source evidence for the run task and for each recorded finding. Results become `Knowledge` nodes with `INFORMS` edges and are available to chain correlation and the context compiler. Ingestion is bounded (`knowledge_auto_max`, default 8 per run) and can be disabled with `--no-auto-knowledge`.

### Protocol and artifact surface

- `js_sourcemap` fetches `.map` files, extracts sources/routes/secret indicators, and reconstructs sources under the engagement directory.
- `http2_probe` checks TLS ALPN `h2`, parses the server SETTINGS frame, and tests `h2c` upgrade handling.
- `apk_analyze` inspects APK package/permissions, DEX/asset URLs and API paths, native ABIs, and redacted secret indicators.
- `cloud_bucket_probe` checks S3/GCS/Azure endpoints for anonymous listing; out-of-scope providers are skipped.
- `passive_dns` combines certificate transparency and DNS-over-HTTPS with scoped DNS records.

### Auth depth

`http_request` now maintains a per-session cookie jar; `auth_compare` and `auth_matrix` accept `method` and `body`, so state-changing authorization comparisons can be tested when active mode is enabled.

---

## Toolchain, browser, proxy, and sandbox

External tools are installed **on demand**, not all upfront:

```bash
python3 -m redloop run --mode auto ...
# agent can call:
tool_status
tool_plan {"name": "nmap"}
tool_ensure {"name": "nmap", "install": true}
```

`tool_ensure` executes the OS-specific plan only when `allow_install` is true (`lab`/`auto` modes). The catalog covers common tools (`curl`, `git`, `jq`, `rg`, `nmap`), web tools (`ffuf`, `nuclei`, `mitmproxy`, `playwright`), recon binaries, and sandbox backends (`bwrap`, `firejail`, `docker`). Plans are per-OS: Termux `pkg`, Debian `apt`, macOS `brew`, Windows `winget`, Go/Python installers.

Browser and proxy tools use the local MCP servers:

```bash
proxy_control {"action": "send", "payload": {"method": "GET", "url": "https://target/"}}
proxy_control {"action": "api_patterns", "payload": {"domain": "target"}}
proxy_control {"action": "ensure"}          # start the Studio backend if it is down
browser_open {"url": "...", "engine": "playwright", "mode": "headless"}
browser_action {"tool": "browser_snapshot", "engine": "playwright", "mode": "headless"}
browser_open {"url": "...", "engine": "chrome-devtools", "mode": "headed"}
```

`proxy_control` is the preferred HTTP/traffic engine: `send`/`replay`/`fuzz` are scope-checked, saved as evidence, and update coverage. `http_request` remains a fallback. `api_discover` is no longer offered to the model; use MITM Studio `api_patterns`/`openapi` or the browser network capture instead.

`mcp.local.json` ships headless/headed profiles for Playwright and Chrome DevTools (`playwright-headless`, `playwright-headed`, `chrome-devtools-headless`, `chrome-devtools-headed`). On a laptop, enable the headed profile; on Termux, keep headless. RedLoop loads `mcp.local.json` by default (only `enabled: true` servers) when no other MCP config is supplied. Every configured server is launched from the in-repo `redloop/mcp_bundle` using portable `{python}`/`{bundle}`/`{redloop_home}` tokens; bundled pure-Python servers need no virtualenv, bundled JS runtimes extract once into `$REDLOOP_HOME/mcp-runtime`, and built-in Python fallbacks cover missing Node/Chromium/graphicle/MITM/SurrealDB runtimes so tools do not fail with missing-binary startup errors.

Sandboxed command execution:

```bash
sandbox_backends
sandboxed_shell {"command": "nmap -sV 10.0.0.5", "backend": "bwrap"}
```

If no sandbox backend exists, `sandboxed_shell` refuses rather than silently running unconfined.

---

## Agents and parallel work

Role presets:

| Role | Responsibility |
|---|---|
| `lead` | Socratic quality gate: asks what/how/why/how effective, pushes children until evidence and gaps are complete |
| `recon` | Exhaustive in-scope surface mapping: passive, DNS, transport, web, JS/API, browser, infrastructure |
| `analyst` | Drives observations to evidence-backed findings and closes every applicable coverage dimension |
| `exploit` | Authorized red-team exploitation to the strongest demonstrable impact within scope |
| `validator` | Independent reproduction, annotated proof frames, CVSS, severity, and OWASP mapping |
| `reporter` | Human-toned HTML/LaTeX report with cover, executive summary, OWASP matrix, and detailed findings |

Every child response must end with `WHAT / HOW / WHY / EVIDENCE / GAPS`. The delegation tool checks those sections, tool use, evidence IDs, and findings; if incomplete, it re-delegates with the exact missing questions. `delegation_qa_rounds` controls how many times.

The validator can turn a screenshot into an annotated proof frame:

```bash
proof_frame {"image_path": "shot.png", "title": "...", "finding_id": "find_...", "annotations": [...]}
```

The reporter exports:

```bash
redloop report --scope <file> --format html  --out report.html
redloop report --scope <file> --format latex --out report.tex
```

The HTML/LaTeX output includes a cover page, engagement context, executive summary, severity bar chart, OWASP Top 10 failure matrix, coverage table, detailed findings (CVSS vector + score + severity + OWASP rank, observation, impact, reproduction, PoC, affected component, remediation, references), and an evidence index.

There are **six role presets**. In a normal run there is one lead and at most one child active. `spawn_workers` runs multiple specialist children concurrently, up to `parallel_workers` (default 3), each with its own session, prompt, and restricted tool set.

Parallel tool calls are handled by the planner's batch scheduler, not by letting the LLM fire unordered calls:

- VOI-ranked batch, max `planner_batch` actions
- per-host concurrency limit from the health monitor
- circuit breaker on repeated failures
- one synthetic assistant message with multiple `tool_calls`
- results serialized into the event log, graph, coverage, and attempt ledger

The planner is a deterministic controller, not another LLM agent. It decides *what to execute*; the LLM handles deferred properties and narrative reasoning.

---

## Sessions and storage

```text
~/.redloop/
  redloop.db              # local SQLite run store:
                          #   sessions, run_events, run_chat, run_inbox,
                          #   run_artifacts, ui_runs (scope/config/log/status)
  lessons.db              # global learned lessons
  engagements/<name>-<hash8>/<session-id>/
    findings.db           # SQLite findings
    graph.db              # derived attack graph
    coverage.db           # coverage obligations
    campaign.db           # campaign tasks for this session
    context.db            # context DAG + compiled bundles
    plan.db               # planner attempt ledger
    evidence/             # redacted evidence records + hashes
  runtime/ui-runs/<id>/   # short-lived launch files, removed after run exit
  mcp-runtime/            # extracted bundled MCP runtimes (local only)
  logs/                   # MCP stderr logs and local audit logs
```

All run/session details — metadata, event log, chat, inbox, tool artifacts, UI run scope/config/status/log — live in the local SQLite database under `REDLOOP_HOME`. Nothing under `REDLOOP_HOME` is committed or pushed; `.gitignore` also excludes accidental local runtime outputs in the workspace. Older file-backed `sessions/<id>/` directories (if present locally) are imported into `redloop.db` on startup.

Engagement state is **per session**: a new session starts with isolated graph, findings, coverage, campaign, evidence, and context stores; resuming a session reuses its own stores. Subagent child sessions explicitly share their parent session's directory, so one scan's delegation stays in one memory scope. Scope-based CLI views (report/graph/coverage listings) resolve the newest session for the scope. Older sessions whose metadata points at the legacy scope-level root keep working unchanged.

Session selection is explicit: the UI and chat/btw endpoints target a session only when one is selected or a run is active — they never silently fall back to the newest stored session. Learned lessons (`lessons.db`) are the one deliberate exception: they are global across sessions so mistakes carry forward.

Event types: `session/start`, `turn/start`, `user/message`, `assistant/message`, `tool/call`, `tool/result`, `error`, `turn/end`. The message history sent to the model is derived from this log and compiled per session (recent tail + retrieved prior events + graph slice + open obligations, within the configured token budget).

Reload a session:

```bash
python3 -m redloop sessions replay <id>
python3 -m redloop run --resume <id> --scope scopes/example.scope.json --task "Continue"
```

Resuming refuses if the scope hash changed.

---

## Subagents

`spawn_subagent` runs a child session with a role-specific tool set:

| Role | Focus | Tool posture |
|---|---|---|
| `recon` | DNS, TLS, ports, browser/API surface | Mapping only; no probe/exploit tools |
| `analyst` | Hypothesis testing, evidence, findings | HTTP + probes + findings |
| `exploit` | Authorized active proof | HTTP + probes + shell (approval) + findings |
| `validator` | Independent reproduction | HTTP + read/update findings |
| `reporter` | Synthesize the report | Findings + `write_report` |

The lead should delegate campaign tasks with `campaign_delegate`, not ad-hoc `spawn_subagent`. Child sessions share the scope and engagement store, so their graph/coverage updates flow back to the campaign. A child never prompts the parent's terminal: if the parent is interactive, child `ask` decisions are denied. Use `--yes` in a lab if you want autonomous children.

Depth is limited by `max_subagent_depth` (default 1).

---

## MCP

Add servers to `redloop.json`:

```json
{
  "allow_mcp": true,
  "mcp_servers": {
    "payloads": {
      "command": "python",
      "args": ["-m", "payload_server"],
      "enabled": true,
      "env": {"API_KEY": "..."}
    }
  },
  "mcp_allowed": {
    "payloads": ["search_payloads", "get_payload"]
  }
}
```

Then:

```bash
python3 -m redloop mcp tools payloads
python3 -m redloop run --scope ... --allow-mcp --task "Search for an XSS payload for an attribute context"
```

This repo also ships `mcp.local.json` and the self-contained `redloop/mcp_bundle/` directory. It enables read-only servers (`aegis-scope`, `payload-gen-helper`, `skills-picker`, `tool-enforcer`, `graphicle`), the traffic engine (`mitm-studio`), and headless browsers (`playwright-headless`, `chrome-devtools-headless`). Expensive or headed profiles (`instabox-pool`, `surrealdb`, headed browsers, report writer) stay disabled unless you enable them. All server sources, data indexes, Python dependencies, npm runtime archives, and fallback implementations live in the repo; config entries use portable tokens (`{bundle}`, `{python}`, `{redloop_home}`, `{home}`, `{cwd}`) resolved at load time. RedLoop loads this file by default when no `redloop.json` MCP block exists:

```bash
python3 -m redloop mcp list --mcp-config mcp.local.json
python3 -m redloop mcp doctor
python3 -m redloop mcp smoke --mcp-config mcp.local.json
python3 -m redloop mcp smoke --mcp-config mcp.local.json --all
python3 -m redloop mcp tools payload-gen-helper --mcp-config mcp.local.json
python3 -m redloop run --scope scopes/example.scope.json \
  --allow-mcp --mcp-config mcp.local.json \
  --task "Use payload-gen-helper to suggest payloads for a JSON API injection test"
```

`doctor` reports detected runtimes and which servers use bundled runtimes versus built-in Python fallbacks. The fallbacks keep every tool callable without hard missing-binary failures: graphicle serves its 16 tools from a local source index, MITM Studio falls back to a built-in HTTP traffic engine, SurrealDB falls back to a JSON store, aegis-scope/aegis-report have Python implementations, and the Playwright/Chrome DevTools catalogs fall back to HTTP navigation/snapshot support. See `redloop/mcp_bundle/README.md` for details and environment overrides.

A server not in `mcp_allowed` triggers an approval; a tool not in the list is denied. `proxy_control`, `browser_open`, `browser_action`, and raw `mcp_call` target URLs are scope-checked before dispatch. MCP servers are still separate processes with their own permissions; a server can do more than its advertised tool, so treat each one as a trust boundary. `aegis-scope` is useful as a second, independent scope gate when its engagement file matches yours. Servers with an `ensure` block (MITM Studio) are started automatically before the run when their control URL is not answering.

---

## Skills

Skills are Markdown files with YAML frontmatter. Only the name and description are advertised in the system prompt; the body is loaded on demand with the `skill` tool. This keeps the working set small even with dozens of skills.

```text
skills/
  authz-matrix/SKILL.md
  state-machine/SKILL.md
  recon-coverage/SKILL.md
  evidence-discipline/SKILL.md
  chain-analysis/SKILL.md
```

Frontmatter:

```markdown
---
name: authz-matrix
description: Test object, field, function, and tenant authorization as a matrix.
tags: authorization, idor, tenant
---

# Authorization matrix
...
```

Discovery order (first match wins):

1. `skills/` in the working directory
2. `.redloop/skills/`
3. `~/.config/redloop/skills/`
4. `~/.redloop/skills/`
5. the repository's built-in `skills/`

Add a project-specific skill:

```bash
mkdir -p skills/my-target
cat > skills/my-target/SKILL.md <<'EOF'
---
name: my-target
description: Target-specific authentication and tenant model.
---

# My target
...
EOF
```

The model can then call `list_skills` or `skill` with `my-target`. Use `--skills-dir <path>` (repeatable) for an extra root. Skills are guidance, not authorization: the scope gate still applies.

---

## Platforms

RedLoop runs on Linux, macOS, Windows, and Termux. It uses only the Python standard library (3.11+).

- **Linux / macOS / Termux:** `python3 -m redloop ...`
- **Windows:** `python -m redloop ...` from PowerShell or `cmd.exe`
- The `shell` tool uses `/bin/sh -c` on POSIX and `%COMSPEC% /c` on Windows. For PowerShell explicitly, pass `powershell -NoProfile -Command "..."` as the command.
- `mcp.local.json` is portable across machines through the bundled servers and config tokens (`{python}`, `{bundle}`, `{redloop_home}`, `{home}`, `{cwd}`). Optional external runtimes (Node, Chromium, native graphicle, MITM Studio, SurrealDB) are auto-detected and fall back to bundled Python implementations; `python -m redloop mcp doctor` shows the chosen mode for each server. Point `--mcp-config` at your own server file to use custom MCP servers.
- `make` targets are optional convenience; the `python -m redloop` commands work everywhere.



Add a tool:

1. Create `redloop/tools/my_tool.py`.
2. Return a `ToolSpec` with a JSON Schema, handler, and action.
3. Register it in `redloop/cli.py::_registry`.

Add a role:

1. Add the tool set in `redloop/roles.py`.
2. Add the prompt in `redloop/prompts.py`.
3. Add the choice to the CLI enum.

Add a provider: implement `complete(messages, tools) -> LLMResponse` in `redloop/llm.py`; the loop only needs that contract.

---

## Tests

```bash
cd redloop
python3 -m unittest discover -s tests -v
```

The suite covers scope matching, policy decisions, redaction, the loop with a mock model, and a real local HTTP request with evidence capture.

---

## How it compares

| | RedLoop | OpenCode | DeepSeek Harness |
|---|---|---|---|
| Primary goal | Authorized red teaming | General coding | General agent runtime |
| Scope gate | Yes, in the tool layer | No (permissions only) | No (sandbox + approvals) |
| OS sandbox | No (run in a VM) | No | Yes (Landlock/Seatbelt/ACL) |
| Findings/evidence | First-class | No | No |
| Session log | JSONL events | SQLite events | Append-only typed events |
| Extensibility | Tools/roles/MCP | Plugins/MCP | Everything is a plugin |
| UI | CLI | TUI/desktop/web | Web/desktop/headless/ACP |

RedLoop borrows the harness shape, not the code. If you need sandboxed execution, run it inside a container; if you need a GUI, the event log and SQLite store are ready for a local server.

---

## Roadmap

- [x] Durable event log, scope gate, policy, tools, findings, evidence
- [x] MCP tools and lazy skills
- [x] Typed world graph with entity resolution and `redloop graph`
- [x] Coverage obligations, gaps, and automatic frontier injection
- [x] Hybrid BM25 + provenance DAG context compiler with budget
- [x] External recon: crawl, JS extraction, API discovery, auth diff
- [x] Identity-aware coverage lattice, VOI planner, health-aware scheduler
- [x] Graphicle / skills-picker / tool-enforcer MCP wrappers
- [x] Dynamic toolchain, browser/proxy profiles, sandboxed shell
- [x] Parallel specialist workers and planner batch execution
- [x] Delegation QA, annotated proof frames, HTML/LaTeX reports with OWASP matrix
- [x] Chain A*, OpenAPI/GraphQL/WebSocket intake, active input probes, cookie jar
- [x] Observation signals, role/knowledge chain enablers, coverage injection off by default
- [x] FSM inference and out-of-order transition execution
- [x] CSRF, session fixation, OAuth redirect, MFA, and SAML/SSO probes
- [x] Step-by-step chain executor with policy/stop conditions and evidence
- [x] Automatic graphicle ingestion with per-run budget
- [x] Source maps, HTTP/2, APK analysis, cloud buckets, and passive DNS
- [x] Continuous coverage driver with closure and no-progress stop conditions
- [x] Login-backed identity sessions, form bodies, ID enumeration, objective signals, coverage hygiene, closure gate
- [x] Enforced tool routing/workflow and InstaBox remote sandbox backend
- [x] Local chat web workspace with dynamic settings, session resume, `/btw` side notes, provider presets, and launch preflight
- [x] Cross-platform CI (Linux, macOS, Windows)
- [ ] `redloop serve` prompt API and ACP endpoint
- [ ] Compaction / token budgeting
- [ ] Streaming model responses
- [ ] Concurrent tool calls with per-tool concurrency flags
- [ ] Scope editor/validator UI
- [ ] More provider adapters (Anthropic, Gemini)
- [ ] Pluggable report templates and CVSS calculator

---

## Layout

```text
redloop/
  redloop/
    cli.py            # commands and wiring
    loop.py           # agent loop
    session.py        # durable sessions
    events.py         # JSONL event log
    scope.py          # authorization boundary
    policy.py         # allow/ask/deny + approvals
    llm.py            # OpenAI-compatible + mock providers
    prompts.py        # base and role prompts
    roles.py          # role tool scopes
    findings.py       # SQLite finding store + tools
    evidence.py       # evidence store + tools
    report.py         # Markdown report
    mcp_client.py     # stdio MCP client
    redact.py         # redaction
    server.py         # read-only local dashboard
    skills.py         # skill discovery and loading
    world/            # typed attack graph, entities, projector
    coverage/         # obligations, generator, coverage tools
    context/          # BM25 retrieval, context DAG, compiler
    plan/             # capabilities, VOI, planner, controller
    exec/             # health-aware scheduler, sandbox
    integrations/     # graphicle, skills-picker, tool-enforcer, browser/proxy
    intake/           # OpenAPI/GraphQL schema intake
    reason/           # chain A* and evidence-backed composition
    toolchain.py      # dynamic CLI tool detection and install plans
    tools/            # tool specs and handlers
  skills/             # built-in skill library
  tests/
  demo/
  scopes/
```

---

## License

MIT. See `LICENSE`.
