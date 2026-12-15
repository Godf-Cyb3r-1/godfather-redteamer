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

1. **No built-in custom target tools.** RedLoop intentionally ships no built-in HTTP, browser, traffic, recon, or vulnerability-probe wrappers. Browser/traffic work goes through OpenCode-equivalent MCP servers (Playwright, Chrome DevTools, MITM Studio), and security CLI tools are selected through the tool-enforcer MCP and executed inside Docker via `sandboxed_shell`.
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

- `domain` grants the exact host, plus subdomains when `include_subdomains` is true. A trailing-dot or bracket variant is normalized. External subdomain/DNS tooling should honor this flag and limit work to in-scope names.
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

External testing workflow:

- **Browser and traffic via MCP.** `playwright` and `chrome-devtools` drive real Chrome; `mitmproxy` exposes MITM Studio (`mitm_studio`). Discover tools with `mcp_list_tools`, then call them with `mcp_call`.
- **CLI tools via tool-enforcer + Docker.** Ask `cybersecurity-tool-enforcer` to choose a tool (`recommend_tool`), check/install/verify it (`check_installed` → `install_plan` → `install_tool` → `verify_install`), then run it inside Docker with `sandboxed_shell(backend="docker", image=...)`. The workspace is mounted at `/work`.
- **No built-in wrappers.** The old HTTP/browser/traffic wrappers and all Recon & surface discovery tools were removed; the agent selects external tools at runtime.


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
python3 -m redloop models list|add|remove|map|test
python3 -m redloop certs list|add|show|remove
python3 -m redloop evolve "<prompt>" [--recover] [--profile ...]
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
| `--allow-shell-network` | Allow shell commands that mention in-scope targets (prefer MCP/sandboxed tools for target traffic) |
| `--client-cert` / `--client-key` / `--client-ca` | PEM client-certificate auth paths (or upload via UI) |
| `--cert-bundle <name>` | Use a bundle provisioned with `redloop certs add` |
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
- **External traffic pacing**: the built-in HTTP/recon tools were removed, so the old automatic jitter and browser-header rewriting no longer intercept tool traffic. Configure pacing and headers explicitly in the selected MCP browser/traffic server or Dockerized CLI command.
- **Harness safeguards unchanged**: session logging, evidence capture, tool-enforcer verification, and Docker sandboxing remain in effect.

The mode primarily controls concurrency in this build. It does not alter target-side logs, and no client-side toggle can guarantee that traffic is untraceable.

### Local trace cleanup (opt-in)

Settings → Permissions → **Remove local RedLoop traces after confirmed finding** toggles this on/off (off by default). On the CLI use `--cleanup-traces` to enable or `--no-cleanup-traces` to disable. It runs after a session finishes. It fires only when the engagement has a confirmed non-info finding and deletes RedLoop's own local trace rows from `REDLOOP_HOME/redloop.db`:

- session event log rows, chat rows, inbox rows
- session artifact rows (full tool output, tracebacks)
- the current UI run's stored log

It keeps the session metadata row, findings, evidence, reports, and every target-side log untouched. Cleanup is scoped to the local SQLite store under `REDLOOP_HOME`; a legacy `run.log` file outside `REDLOOP_HOME/ui-runs` is never touched.

### Target trace and log cleanup (opt-in)

Settings → Permissions → **Remove target traces and logs after confirmed finding** (off by default) adds cleanup guidance to the system prompt. On the CLI use `--cleanup-target-traces` / `--no-cleanup-target-traces`. There is no dedicated cleanup tool: the agent inspects the target and its recorded findings, then uses its existing MCP browser/traffic servers or tool-enforcer-selected CLI tools inside `sandboxed_shell` (Docker) to clear application/admin logs, remove uploaded artifacts, or delete target log files, temp files, webshells, and test accounts. The agent adapts the cleanup to the target and verifies each action.

### Client certificate / mTLS primary authentication

Applications that authenticate primarily with a client certificate are supported by passing the configured certificate to the selected MCP browser/traffic server or Dockerized CLI tool. Configure in `redloop.json`:

```json
"client_cert": "/path/to/client.pem",
"client_key": "/path/to/client.key",
"client_key_password": ""
```

Or pass `--client-cert`, `--client-key`, `--client-ca`, `--client-key-password` to `redloop run`, or fill the **TLS / Cert Auth** tab in the Web UI.

**PEM provisioning (upload + anywhere-use):**

- **Web UI:** TLS / Cert Auth tab → **Certificate PEM Provisioning** → choose client cert, private key, optional CA bundle, optional passphrase → **Upload & provision PEMs**. The bundle is stored under `<REDLOOP_HOME>/certs/<name>/` with 0600 permissions and the certificate paths are set automatically in the form. You can select/apply or remove provisioned bundles from the same panel.
- **CLI:**
  ```bash
  python3 -m redloop certs add default --cert client.pem --key client.key [--ca ca.pem] [--key-password ...]
  python3 -m redloop certs list
  python3 -m redloop certs show default
  python3 -m redloop certs remove default
  python3 -m redloop run --scope scopes/target.scope.json --cert-bundle default --task "..."
  ```
- **Runtime exposure everywhere:** for every run with certificate auth configured, RedLoop materializes a content-addressed runtime directory and injects these paths/env vars into the **local shell**, **all MCP server processes**, and **Docker `sandboxed_shell`** runs (mounting the cert dir read-only at `/redloop-certs`):
  - `REDLOOP_CLIENT_CERT`, `REDLOOP_CLIENT_KEY`, `REDLOOP_CLIENT_CA` (when provided), `REDLOOP_CERT_DIR`
  - `REDLOOP_CLIENT_KEY_PASSWORD_FILE` and `REDLOOP_CLIENT_KEY_PASSWORD` (when a passphrase is provided; value is never shown in prompts/evidence)
- The agent system prompt includes a **CERTIFICATE AUTH PROVISIONING** block listing the local and container paths, so any tool/MCP server/CLI command can use the provisioned cert anywhere target mTLS/client-certificate auth is needed (e.g. `curl --cert "$REDLOOP_CLIENT_CERT" --key "$REDLOOP_CLIENT_KEY" ...`, Playwright/Chrome DevTools/MITM Studio configs, tool-enforcer CLI tools). `verify_tls` still controls server-certificate verification in tools that use it.

## Tools

| Tool | Action | What it does |
|---|---|---|
| `mcp_list_tools` / `mcp_call` | mcp | Generic bridge to every configured MCP server (Playwright, Chrome DevTools, MITM Studio, tool-enforcer, payloads, skills, graphicle, ...) |
| `shell` | shell | Local shell command for non-security file analysis; approval by default |
| `sandbox_backends` / `sandboxed_shell` | local/shell | List and run commands in Docker (preferred), bubblewrap, or firejail; workspace mounted at `/work` |
| `instabox_shell` | shell | Run a command on a configured remote InstaBox machine |
| `capture_evidence` | evidence | Text/artifact capture with SHA-256 and redaction |
| `list_evidence` / `read_evidence` | evidence | Inspect the evidence store |
| `record_finding` | findings | Create/dedupe a finding (severity, status, evidence) |
| `list_findings` / `get_finding` / `update_finding` / `finding_stats` | findings | Query and update findings |
| `chain_analysis` / `chain_execute` | local | Rank attack chains, then execute one with explicit `step_actions`, evidence, and stop conditions |
| `spawn_subagent` / `spawn_workers` | subagent | Specialist child or health-sized parallel workers |
| `skill` / `list_skills` | local | Load a skill's full instructions on demand |
| `workflow_plan` / `record_lesson` / `list_lessons` | local | Optional plan recording and persistent lessons |
| `list_obligations` / `next_obligations` / `update_obligation` / `coverage_stats` / `coverage_audit` | coverage | Query, audit, and explicitly update the coverage frontier |
| `proof_frame` | evidence | Annotated screenshot proof with redaction boxes |
| `write_report` | local | Export Markdown/HTML/LaTeX report in the reporter role |
| `campaign_status` / `campaign_next` / `campaign_plan` / `campaign_delegate` / `campaign_update` | local/subagent | Campaign task tracking, delegation, and updates |
| `health_check` / `master_plan` | local | Orchestrator health and next-decision planning |
| `next_actions` / `plan_stats` | local | VOI-ranked deferred planner frontier and attempt ledger |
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

- `capture_evidence` / `read_evidence` → evidence node
- `record_finding` / `update_finding` → finding node, `AFFECTS`, evidence links, target host/endpoint
- `spawn_subagent` → child session, `SPAWNED`
- `mcp_call` → MCP observation, session `PRODUCED` / `USED_MCP` edges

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

Obligations are persisted in `coverage.db`, deduplicated by a stable fingerprint, and ranked by priority. They are generated automatically from graph nodes after tool results; built-in probes no longer auto-cover obligations, so the agent records outcomes explicitly with `update_obligation` (or `coverage update`).

Identity-dependent obligations (`authz.field`, `authz.function`, `tenant.isolation`) are only generated when identities are configured; without identities they are untestable noise. Literal object-ID paths are collapsed into one endpoint family (`/profile/{id}`) so guessed URLs do not multiply the frontier. Coverage outcomes are recorded explicitly by the agent (`update_obligation` / `update_finding`) with evidence IDs.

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

- **recon**: in-scope surface mapping using MCP browser/traffic servers and tool-enforcer-selected CLI tools in Docker.
- **surface**: browser network/XHR capture, MITM Studio flow/API inventory, endpoint and parameter cataloguing.
- **test**: hypothesis-driven external tooling and exploitation with evidence.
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

No phase gate or workflow gate blocks execution. `skill` / `list_skills` (and the skills-picker MCP `plan_skills` via `mcp_call`) plus `workflow_plan` are optional planning helpers; `workflow_plan` records a `workflow/plan` event when used. `finish` is never blocked by remaining campaign tasks. Each delegated task includes an objective, target, acceptance criteria, and a required WHAT/HOW/WHY/EVIDENCE/GAPS return. The lead can mark a task blocked with the exact missing capability and continue.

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

- tool failures (invalid arguments, missing MCP servers, schema mismatches)
- delegation QA gaps
- operator feedback via `/learn <lesson>` in the UI or the `record_lesson` tool

Every agent prompt includes `[LEARNED LESSONS]` with lesson IDs. `workflow_plan` optionally records cited lesson IDs in `lessons`; the IDs are part of the `workflow/plan` session event. Resumed sessions replay the last recorded plan from the event log.

Host discovery hygiene applies to external tools selected through the tool-enforcer MCP:

- Strip mailboxes, URLs, and wildcards; reject MX-only names; dedupe; scope-check; resolve every in-scope candidate before probing.
- Unresolved hosts are recorded with the reason; in-scope internal/corp-looking hosts are never silently skipped.
- The chat dossier filters mailbox/MX entries from the asset inventory as well.

Example operator feedback:

```text
/learn Normalize discovered hosts before probing and resolve every in-scope candidate.
/learn Never skip an in-scope host because it looks internal or corporate; confirm alive or mark unresolved.
```

## Autonomous planner (Phase 3)

`--autonomy planner` (default in `--mode auto`) still ranks open coverage obligations by VOI and records attempts, but **no built-in probe capabilities are registered**. `plan/capabilities.py::build_action()` returns `None`; all obligations are deferred to the LLM agent, which chooses MCP servers or tool-enforcer-selected CLI tools (sandboxed in Docker) and records coverage explicitly with `update_obligation`.

```text
coverage gaps
  -> VOI score (impact, subject fan-out, cost, risk, recent attempts, signals)
  -> no built-in capability action: defer to agent
  -> agent picks external tool/MCP server and executes
  -> agent records coverage + evidence
```

```bash
python3 -m redloop run --mode auto --autonomy planner ...
python3 -m redloop plan next --scope <file>
python3 -m redloop plan stats --scope <file>
python3 -m redloop plan attempts --scope <file>
```

Coverage contexts are identity-aware. With `identities` configured, `authz.object` and `tenant.isolation` are generated per identity pair and per tenant pair, not as a single generic obligation.

### MCP integration

MCP is exposed through the generic `mcp_list_tools` / `mcp_call` bridge instead of custom wrappers. Enabled servers in `mcp.local.json`:

- `cybersecurity-tool-enforcer` — select/install/verify external CLI tools (`recommend_tool`, `search_tools`, `check_installed`, `install_plan`, `install_tool`, `verify_install`, ...)
- `playwright` / `chrome-devtools` — real Chrome browser automation, snapshots, console/network inspection
- `mitmproxy` — MITM Studio traffic capture/replay/fuzz/API discovery (`mitm_studio`)
- `payload-gen-helper` — payload suggestions with provenance
- `skills-picker` — phased skill plans (`plan_skills`)
- `graphicle` — project knowledge/source graph
- `aegis-scope` — independent scope gate

Optional servers (`aegis-report`, `instabox-pool`, `surrealdb`) are present but disabled by default.

---

## P1 additions

### Chain engine

`redloop chain list --scope <file>` composes findings into ranked paths:

```text
info_leak -> object_id -> data
object_id -> data
```

Each chain has an impact score, confidence, targets, finding IDs, and evidence IDs. Edges are usable only when both findings exist; the search is A* over capability names (`info_leak`, `object_id`, `auth_bypass`, `ssrf`, `file_read`, `token`, `write`, `admin`, `rce`, `ato`, `data`).

Privileged `Role` nodes discovered from responses become `role_discovery` enablers. Automatic graphicle ingestion stores recall as `Knowledge` nodes; matching knowledge IDs are attached to the chain as supporting evidence.

### Schema intake

Built-in `openapi_ingest`, `graphql_introspect`, and `websocket_probe` tools were removed with the other custom wrappers. Use external CLI or MCP tooling selected through the tool-enforcer MCP and run inside Docker when you need schema ingest, GraphQL introspection, or WebSocket probing, then capture the resulting evidence and findings.

### Observation signals

Tool results produce compact blackboard signals (`objective_candidate`, `external_signal`, `error_signal`, `blocked`). The planner boosts obligations related to a signal, and the context compiler shows the top signals to the LLM. Step-by-step coverage injection is off by default; the LLM sees a compact blackboard and decides, instead of being told every move.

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

### Tool routing and workflow

The prompt requires the agent to **narrate each action in one or two short lines before making a tool call**; the Web UI renders that narration as a compact action card with tool chips, followed by polished collapsible tool-result cards showing status and duration. If a model omits narration before a tool call, the loop adds a short fallback action line so the feed is never silent.

The prompt also enforces external tool sourcing instead of leaving tool choice to chance:

- **Browser/SPA flows** -> `playwright` / `chrome-devtools` MCP servers (real Chrome) via `mcp_call`
- **HTTP capture/replay/fuzz/API discovery** -> `mitmproxy` MCP (`mitm_studio`) via `mcp_call`
- **CLI security tools** -> `cybersecurity-tool-enforcer` MCP (`recommend_tool` -> `check_installed` -> `install_plan` -> `install_tool` -> `verify_install`), then `sandboxed_shell(backend="docker", image=...)`
- **Local non-security analysis** -> `shell`; remote InstaBox -> `instabox_shell`
- **Evidence** -> `capture_evidence`; **finding** -> `record_finding`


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


Generic effectiveness rules now apply to every target:

- Static assets and non-dynamic pages no longer generate authorization/tenant obligations; this keeps the coverage frontier meaningful.
- Every tool result is scanned for `FLAG{...}` / `CTF{...}` / `SECRET{...}` and emits an `objective_candidate` signal.
- Exploit/validator `finish` is blocked when evidence exists but no finding was recorded; `force: true` plus a reason overrides it.
- Shell commands mentioning an in-scope target are denied unless `--allow-shell-network` is set, so target traffic stays on the scope/evidence path.

### Chain execution


### Automatic knowledge ingestion

When MCP is enabled and graphicle is allowlisted, `integrations/knowledge.py` automatically recalls source evidence for the run task and for each recorded finding. Results become `Knowledge` nodes with `INFORMS` edges and are available to chain correlation and the context compiler. Ingestion is bounded (`knowledge_auto_max`, default 8 per run) and can be disabled with `--no-auto-knowledge`.

### Protocol and artifact surface

Built-in source-map, HTTP/2, APK, cloud-bucket, and passive-DNS tools were removed. Use tool-enforcer-selected CLI tools inside Docker, or the MCP browser/traffic servers, and record evidence/findings explicitly.

### Auth depth


---

## Tool-enforcer, MCP browser/traffic, and Docker sandbox

Security CLI tools are not hardcoded in the harness. The agent asks the tool-enforcer MCP for the right tool, verifies installation, and runs it inside Docker:

```text
mcp_call {"server": "cybersecurity-tool-enforcer", "tool": "recommend_tool", "arguments": {"task": "scan TLS on the target"}}
mcp_call {"server": "cybersecurity-tool-enforcer", "tool": "check_installed", "arguments": {"tool": "<tool id>"}}
mcp_call {"server": "cybersecurity-tool-enforcer", "tool": "install_plan", "arguments": {"tool": "<tool id>"}}
mcp_call {"server": "cybersecurity-tool-enforcer", "tool": "install_tool", "arguments": {"tool": "<tool id>", "dry_run": false}}
mcp_call {"server": "cybersecurity-tool-enforcer", "tool": "verify_install", "arguments": {"tool": "<tool id>"}}
sandboxed_shell {"command": "nmap -sV 10.0.0.5", "backend": "docker", "image": "kalilinux/kali-rolling"}
```

Tool-enforcer also exposes `search_tools`, `get_tool`, `compare_tools`, `list_categories`, `list_tools`, `environment_info`, and `catalogue_stats`. If the container image lacks the CLI tool, include the container-side package install in the command. Never install or execute external security CLI tools directly on the operator host; use local `shell` only for non-security local file analysis.

Browser and traffic work uses the OpenCode-equivalent MCP servers configured in `mcp.local.json` with real Chrome:

```text
mcp_list_tools {"server": "playwright"}
mcp_call {"server": "playwright", "tool": "browser_navigate", "arguments": {"url": "https://target/"}}
mcp_call {"server": "playwright", "tool": "browser_network_requests", "arguments": {}}
mcp_call {"server": "chrome-devtools", "tool": "new_page", "arguments": {"url": "https://target/"}}
mcp_call {"server": "mitmproxy", "tool": "mitm_studio", "arguments": {"action": "send", "payload": {"method": "GET", "url": "https://target/"}}}
mcp_call {"server": "mitmproxy", "tool": "mitm_studio", "arguments": {"action": "api_patterns", "payload": {"domain": "target"}}}
```

`mcp.local.json` enables `aegis-scope`, `payload-gen-helper`, `skills-picker`, `cybersecurity-tool-enforcer`, `graphicle`, `mitmproxy`, `playwright`, and `chrome-devtools`; optional `aegis-report`, `instabox-pool`, and `surrealdb` stay disabled. Bundled servers launch from the in-repo `redloop/mcp_bundle` with portable tokens (`{python}`, `{bundle}`, `{redloop_home}`, `{home}`, `{cwd}`); OpenCode-equivalent entries point to `~/.local/bin/playwright-mcp`, `chrome-devtools-mcp`, `mitmproxy-mcp`, and `cyber-tool-enforcer-mcp` with the real Chrome binary. `python3 -m redloop mcp doctor` reports readiness.

Sandboxed command execution:

```text
sandbox_backends
sandboxed_shell {"command": "nmap -sV 10.0.0.5", "backend": "docker", "image": "kalilinux/kali-rolling"}
```

Docker is the preferred backend (`-v <workspace>:/work -w /work`); bubblewrap and firejail remain fallbacks. If no sandbox backend exists, `sandboxed_shell` refuses rather than silently running unconfined.

---

## Agents and parallel work

Role presets:

| Role | Responsibility |
|---|---|
| `lead` | Socratic quality gate: asks what/how/why/how effective, pushes children until evidence and gaps are complete |
| `recon` | In-scope surface mapping using Playwright/Chrome DevTools/MITM Studio MCP servers and tool-enforcer-selected CLI tools inside Docker |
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
| `recon` | Surface mapping via MCP browser/traffic and Dockerized CLI tools | Harness + MCP + sandbox tools |
| `analyst` | Hypothesis testing, evidence, findings | Harness + MCP + sandbox tools + chain/planning |
| `exploit` | Authorized active proof | Harness + MCP + sandbox tools + chain/planning |
| `validator` | Independent reproduction | Harness + MCP + sandbox tools + chain/planning |
| `reporter` | Synthesize the report | Findings/evidence + `write_report` |

The lead should delegate campaign tasks with `campaign_delegate`, not ad-hoc `spawn_subagent`. Child sessions share the scope and engagement store, so their graph/coverage updates flow back to the campaign. A child never prompts the parent's terminal: if the parent is interactive, child `ask` decisions are denied. Use `--yes` in a lab if you want autonomous children.

Depth is limited by `max_subagent_depth` (default 1).

---

## Self-Evolve — self-recovery & self-upgrade

**Self-Evolve** lets a model recover or upgrade any part of RedLoop from an operator prompt. It runs a **separate unrestricted evolver agent** (`redloop/evolve.py::SelfEvolveAgent`, role `evolver`) with its own session (`kind="self-evolve"`), scope, prompt, and tool registry (no engagement tools): source code, prompts, roles, tools, UI, MCP configuration, model profiles/mappings, skills, docs, tests, configuration, dependencies, scripts, or host setup. It is intentionally not limited to safe/cosmetic edits — the operator's prompt is the specification.

**Preloaded setup skill:** every Self-Evolve run automatically injects `skills/self-evolve/SKILL.md` into the evolver prompt. It is a clear map of the current harness — repository layout and file responsibilities, CLI/UI surfaces, MCP/model configuration, certificate provisioning, storage paths, Self-Evolve contract, verification commands, and change recipes — so the agent does not need to read every file. It reads only the targeted files relevant to your prompt, and is instructed to update the skill whenever it changes the architecture.

**Execution discipline:** Self-Evolve enforces a short inspection budget (targeted reads, no repeated reads/scans), uses a large recent-context window so earlier reads are not forgotten, retries grep-style alternation queries as regex in `evolve_search`, and requires concrete file changes plus a `finish` call. If the step budget is exhausted without a successful `finish`, the result is marked `incomplete` (not `completed`), and verification failures are fed back for repair rounds.

It supports both **self-upgrade** (change/extend/redesign the harness) and **self-recovery** (collect diagnostics, including compile checks and the unit suite, then repair the harness). Every run takes a pre-run snapshot so changes can be rolled back; verification runs compile/tests and can feed failures back to the agent for repair rounds.

### Use the configured model

```bash
python3 -m redloop evolve "Add a scheduled task scheduler to the harness and wire it into the CLI and UI"
python3 -m redloop evolve --recover
python3 -m redloop evolve --recover --prompt "Repair whatever broke the UI chat endpoint"
```

### Add and map a new model for Self-Evolve

```bash
python3 -m redloop models add deepseek-alt \
  --model deepseek-v4.1-flash \
  --base-url https://opencode.ai/zen/go/v1 \
  --api-key-file ~/.config/redloop/provider_key \
  --map

python3 -m redloop models list
python3 -m redloop models test deepseek-alt
python3 -m redloop evolve --profile deepseek-alt "Redesign the settings dialog"
```

- `--profile configured` forces the configured main model.
- `--profile <name>` uses a saved profile; omitting `--profile` uses the mapped `evolve` profile or the configured model when unmapped.
- Raw keys passed to `models add --api-key` / the UI are written to `<REDLOOP_HOME>/keys/` with mode 600; `models.json` stores only the key path. Profiles can also reference `--api-key-env` or config `model_profiles` / `evolve_model`.
- Switch the mapping back with `python3 -m redloop models map configured`; remove a profile with `models remove <name>`.

### Recovery snapshots

```bash
python3 -m redloop evolve --snapshots
python3 -m redloop evolve --rollback last
python3 -m redloop evolve --rollback <snapshot-id>
```

Snapshots live under `<REDLOOP_HOME>/evolve/snapshots/`; rollback restores the harness tree and external files touched through the Self-Evolve file tools. Verification can be disabled with `--no-verify`, customised with repeatable `--verify-command` flags, and repair rounds controlled with `--verify-rounds`.

### Self-Evolve in the Web UI

The header **SE** button (and the **Self-Evolve** rail card) opens the Self-Evolve panel:

- prompt + mode (`Upgrade / change harness` or `Recover / repair harness`), noting the separate evolver agent preloads the `self-evolve` setup skill
- model profile selector (configured model or any saved profile), profile manager (save, test connection, map as Self-Evolve default, remove)
- verify + auto-repair toggle and map-default toggle
- live output log and **Recovery Snapshots** list with one-click rollback

The evolver has `evolve_list_files`, `evolve_search`, `evolve_read_file`, `evolve_write_file`, `evolve_patch_file`, `evolve_delete_path`, `evolve_run_command` (unrestricted host shell), `evolve_diagnostics`, and `finish`. Backend endpoints: `GET/POST /api/models`, `GET /api/evolve`, `POST /api/evolve/start|stop|rollback`. Restart any long-lived process (for example `redloop ui`) after a Self-Evolve run that changes code so it loads the upgraded code.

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

This repo also ships `mcp.local.json` and the self-contained `redloop/mcp_bundle/` directory. Enabled servers are `aegis-scope`, `payload-gen-helper`, `skills-picker`, `cybersecurity-tool-enforcer`, `graphicle`, `mitmproxy`, `playwright`, and `chrome-devtools` — the last four mirror the OpenCode local binaries and real Chrome. Optional servers (`aegis-report`, `instabox-pool`, `surrealdb`) stay disabled unless you enable them. Bundled servers use the in-repo `redloop/mcp_bundle` with portable tokens (`{bundle}`, `{python}`, `{redloop_home}`, `{home}`, `{cwd}`) resolved at load time; pure-Python servers need no virtualenv and bundled JS runtimes extract once into `$REDLOOP_HOME/mcp-runtime`. RedLoop loads this file by default when no `redloop.json` MCP block exists:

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

`doctor` reports detected runtimes and launch modes for configured servers. Bundled servers retain their local fallbacks (graphicle local source index, SurrealDB JSON store, Python scope/report implementations, and Node/Python browser bundles via `redloop/mcp_bundle`), while the OpenCode-equivalent `playwright`, `chrome-devtools`, `mitmproxy`, and `cybersecurity-tool-enforcer` entries launch the local binaries directly. See `redloop/mcp_bundle/README.md` for bundle details and environment overrides.

`mcp_call` is the generic bridge for every configured server; `mcp_allowed` in the config lists allowed tools per server. MCP servers are separate processes with their own permissions; a server can do more than its advertised tool, so treat each one as a trust boundary. `aegis-scope` is useful as a second, independent scope gate when its engagement file matches yours.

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
  self-evolve/SKILL.md   # preloaded harness setup map for the Self-Evolve agent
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
- `mcp.local.json` is portable across machines through bundled servers, config tokens (`{python}`, `{bundle}`, `{redloop_home}`, `{home}`, `{cwd}`), and the OpenCode-equivalent `~/.local/bin` binaries for Playwright, Chrome DevTools, MITM Studio, and tool-enforcer. Optional external runtimes (Node, Chromium, native graphicle, SurrealDB) are auto-detected and fall back to bundled Python implementations; `python -m redloop mcp doctor` shows the chosen mode for each server. Point `--mcp-config` at your own server file to use custom MCP servers.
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

The suite covers scope matching, policy decisions, redaction, the loop with a mock model, MCP server handshakes (including the OpenCode-equivalent tool-enforcer and browser/traffic servers), and sandboxed tool behavior.

---

## How it compares

| | RedLoop | OpenCode | DeepSeek Harness |
|---|---|---|---|
| Primary goal | Authorized red teaming | General coding | General agent runtime |
| Scope gate | Yes, in the tool layer | No (permissions only) | No (sandbox + approvals) |
| OS sandbox | Docker/bubblewrap/firejail via `sandboxed_shell` | No | Yes (Landlock/Seatbelt/ACL) |
| Findings/evidence | First-class | No | No |
| Session log | JSONL events | SQLite events | Append-only typed events |
| Extensibility | Tools/roles/MCP | Plugins/MCP | Everything is a plugin |
| UI | CLI | TUI/desktop/web | Web/desktop/headless/ACP |

RedLoop borrows the harness shape, not the code. External security CLI tools run inside Docker via `sandboxed_shell`; the session event log and SQLite store remain ready for a local server or additional clients.

---

## Roadmap

- [x] Durable event log, scope gate, policy, tools, findings, evidence
- [x] MCP tools and lazy skills
- [x] Typed world graph with entity resolution and `redloop graph`
- [x] Coverage obligations, gaps, and automatic frontier injection
- [x] Hybrid BM25 + provenance DAG context compiler with budget
- [x] MCP browser/traffic integration (Playwright, Chrome DevTools, MITM Studio) with real Chrome
- [x] Identity-aware coverage lattice, VOI planner, health-aware scheduler
- [x] OpenCode-equivalent tool-enforcer MCP and generic `mcp_list_tools`/`mcp_call` bridge
- [x] Tool-enforcer-selected CLI tools executed in Docker sandbox
- [x] Parallel specialist workers and planner batch execution
- [x] Delegation QA, annotated proof frames, HTML/LaTeX reports with OWASP matrix
- [x] Chain A*, OpenAPI/GraphQL/WebSocket helper libraries, cookie jar
- [x] Observation signals, role/knowledge chain enablers, coverage injection off by default
- [x] FSM inference and out-of-order transition execution
- [x] Removed built-in active probes, HTTP/browser/traffic wrappers, and all Recon & surface discovery tools
- [x] Step-by-step chain executor with explicit step actions, stop conditions, and evidence
- [x] Automatic graphicle ingestion with per-run budget
- [x] Tool-sourcing prompt, role scoping, and Docker-first CLI execution
- [x] Continuous coverage driver with closure and no-progress stop conditions
- [x] Self-Evolve: model-driven self-recovery/self-upgrade, model profiles/mapping, snapshots/rollback, UI panel
- [x] Identity profiles, objective signals, coverage hygiene, explicit coverage updates
- [x] Tool sourcing prompt/workflow and InstaBox remote sandbox backend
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
    evolve.py         # Self-Evolve: snapshots, diagnostics, verification, unrestricted agent
    models.py         # named model profiles, mappings, key-file storage, provider test
    certs.py          # PEM cert bundle provisioning, runtime paths/env, Docker mount contract
    integrations/     # automatic graphicle knowledge ingestion
    intake/           # OpenAPI/GraphQL schema helper libraries
    mcp_bundle/       # bundled MCP servers, launchers, fallbacks
    reason/           # chain A* and evidence-backed composition
    tools/            # harness tool specs and handlers (evolve.py = Self-Evolve tools)
  skills/             # built-in skill library
  tests/
  demo/
  scopes/
```

---

## License

MIT. See `LICENSE`.

## Built-in tool removal note

All built-in custom target tools were intentionally removed: the HTTP/browser/traffic wrappers (`http_request`, `proxy_control`, `browser_open`, `browser_action`), all Recon & surface discovery tools (18), the active vulnerability probes (19), and the old toolchain wrappers. Use the configured MCP servers (`playwright`, `chrome-devtools`, `mitmproxy`, `cybersecurity-tool-enforcer`, `payload-gen-helper`, `skills-picker`, `graphicle`, `aegis-scope`) through `mcp_list_tools`/`mcp_call`, and run CLI security tools inside Docker via `sandboxed_shell(backend="docker")`.
