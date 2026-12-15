#!/usr/bin/env node
/**
 * Aegis Scope Broker — fail-closed scope enforcement as an MCP server.
 *
 * This is a v2-OpenCode-compatible port of the idea behind AegisHunt's
 * `scope-gate` / `target-guard`: make out-of-scope target traffic a hard
 * error instead of a log line.
 *
 * It does NOT sandbox `bash`. It gives agents a safe, auditable network
 * path (`guarded_fetch`) and a `scope_check` tool they can call first.
 * For real enforcement, run agents with `bash` set to "ask"/"deny" and
 * route target traffic through this server.
 *
 * Env:
 *   SCOPE_DIR               directory containing scope JSON files
 *   SCOPE_FILE              optional scope file to load at startup
 *   SCOPE_AUDIT_LOG         JSONL audit log path
 *   SCOPE_ALLOW_MUTATING    "1" to allow POST/PUT/PATCH/DELETE
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

const SCOPE_DIR = path.resolve(
  process.env.SCOPE_DIR || path.join(os.homedir(), ".config", "opencode", "scopes"),
);
const AUDIT_LOG = path.resolve(
  process.env.SCOPE_AUDIT_LOG || path.join(process.cwd(), "scope-audit.jsonl"),
);
const ALLOW_MUTATING = process.env.SCOPE_ALLOW_MUTATING === "1";

let current = null; // { programId, inScope, outOfScope, source, loadedAt, raw }

function audit(entry) {
  try {
    fs.mkdirSync(path.dirname(AUDIT_LOG), { recursive: true });
    fs.appendFileSync(AUDIT_LOG, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n");
  } catch {
    /* audit must never break a request */
  }
}

function normalizeScope(obj, source) {
  if (!obj || typeof obj !== "object") throw new Error("scope must be an object");
  if (!Array.isArray(obj.inScope)) throw new Error("scope.inScope must be an array");
  if (obj.outOfScope !== undefined && !Array.isArray(obj.outOfScope))
    throw new Error("scope.outOfScope must be an array");
  return {
    programId: String(obj.programId || "unnamed"),
    inScope: obj.inScope.map(String),
    outOfScope: (obj.outOfScope || []).map(String),
    allowedTestTypes: Array.isArray(obj.allowedTestTypes) ? obj.allowedTestTypes.map(String) : [],
    source: source || "inline",
    loadedAt: new Date().toISOString(),
    raw: obj,
  };
}

function loadScopeFile(file) {
  const abs = path.resolve(SCOPE_DIR, file);
  const root = SCOPE_DIR.endsWith(path.sep) ? SCOPE_DIR : SCOPE_DIR + path.sep;
  if (!abs.startsWith(root)) throw new Error(`scope path must stay inside SCOPE_DIR (${SCOPE_DIR})`);
  const obj = JSON.parse(fs.readFileSync(abs, "utf8"));
  return normalizeScope(obj, abs);
}

/** Parse a scope pattern: host, wildcard host, optional scheme and path. */
function parsePattern(raw) {
  let s = String(raw).trim().toLowerCase();
  if (!s) return null;
  let scheme = "";
  const m = s.match(/^([a-z][a-z0-9+.-]*):\/\//);
  if (m) {
    scheme = m[1];
    s = s.slice(m[0].length);
  }
  const slash = s.indexOf("/");
  let host = slash === -1 ? s : s.slice(0, slash);
  let p = slash === -1 ? "/" : s.slice(slash);
  host = host.replace(/:\d+$/, "").replace(/\.$/, "");
  if (!host) return null;
  p = p.replace(/\/+$/, "") || "/";
  if (p === "/*") p = "/";
  return { scheme, host, path: p };
}

function parseTarget(input) {
  let s = String(input).trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "https://" + s;
  const u = new URL(s);
  return {
    scheme: u.protocol.replace(":", ""),
    host: u.hostname.toLowerCase().replace(/\.$/, ""),
    path: (u.pathname.replace(/\/+$/, "") || "/"),
    href: u.href,
  };
}

function hostMatches(pattern, target) {
  if (pattern.host.startsWith("*.")) {
    const suffix = pattern.host.slice(2);
    return target.host === suffix || target.host.endsWith("." + suffix);
  }
  return target.host === pattern.host;
}

function pathMatches(pattern, target) {
  if (pattern.path === "/") return true;
  return target.path === pattern.path || target.path.startsWith(pattern.path + "/");
}

function evaluate(input) {
  if (!current) return { allowed: false, reason: "no scope loaded (fail closed)" };
  let target;
  try {
    target = parseTarget(input);
  } catch {
    return { allowed: false, reason: "invalid target URL" };
  }
  for (const raw of current.outOfScope) {
    const p = parsePattern(raw);
    if (!p) continue;
    if (p.scheme && p.scheme !== target.scheme) continue;
    if (hostMatches(p, target) && pathMatches(p, target)) {
      return { allowed: false, reason: `out of scope: ${raw}`, target };
    }
  }
  if (current.inScope.length === 0) {
    return { allowed: false, reason: "empty inScope list (fail closed)", target };
  }
  for (const raw of current.inScope) {
    const p = parsePattern(raw);
    if (!p) continue;
    if (p.scheme && p.scheme !== target.scheme) continue;
    if (hostMatches(p, target) && pathMatches(p, target)) {
      return { allowed: true, reason: `matched: ${raw}`, target, matched: raw };
    }
  }
  return { allowed: false, reason: "target does not match any inScope entry", target };
}

function text(value) {
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

const server = new Server(
  { name: "aegis-scope-broker", version: "0.1.0" },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "scope_set",
      description:
        "Load an engagement scope from a JSON file inside SCOPE_DIR, or from an inline scope object. Replaces the active scope.",
      inputSchema: {
        type: "object",
        properties: {
          file: { type: "string", description: "Filename inside SCOPE_DIR, e.g. bb-example.json" },
          scope: {
            type: "object",
            description: "Inline scope object: { programId, inScope[], outOfScope[] }",
          },
        },
        additionalProperties: false,
      },
    },
    {
      name: "scope_status",
      description: "Show the currently loaded scope and its source.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
    {
      name: "scope_check",
      description:
        "Check whether a URL is in the loaded scope. Returns allowed, the matched rule, and the reason.",
      inputSchema: {
        type: "object",
        properties: { url: { type: "string" } },
        required: ["url"],
        additionalProperties: false,
      },
    },
    {
      name: "guarded_fetch",
      description:
        "Fetch an in-scope URL through the scope gate. Refuses out-of-scope targets, follows redirects only after re-checking each hop, and writes an audit entry. Mutating methods require SCOPE_ALLOW_MUTATING=1.",
      inputSchema: {
        type: "object",
        properties: {
          url: { type: "string" },
          method: { type: "string", description: "HTTP method, default GET" },
          headers: { type: "object", additionalProperties: { type: "string" } },
          body: { type: "string" },
          maxBytes: { type: "number", description: "Response body cap, default 1048576" },
        },
        required: ["url"],
        additionalProperties: false,
      },
    },
    {
      name: "scope_list_files",
      description: "List JSON scope files available in SCOPE_DIR.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args = {} } = request.params;
  try {
    if (name === "scope_set") {
      if (args.scope) {
        current = normalizeScope(args.scope, "inline");
      } else if (args.file) {
        current = loadScopeFile(args.file);
      } else {
        throw new Error("provide either `file` or `scope`");
      }
      audit({ tool: "scope_set", programId: current.programId, source: current.source });
      return {
        content: [
          {
            type: "text",
            text: text({
              loaded: current.programId,
              source: current.source,
              inScope: current.inScope.length,
              outOfScope: current.outOfScope.length,
              allowedTestTypes: current.allowedTestTypes,
              note: current.inScope.length === 0 ? "WARNING: empty inScope means every target is denied" : undefined,
            }),
          },
        ],
      };
    }

    if (name === "scope_status") {
      if (!current) {
        return { content: [{ type: "text", text: text({ loaded: false, scopeDir: SCOPE_DIR, auditLog: AUDIT_LOG }) }] };
      }
      return {
        content: [
          {
            type: "text",
            text: text({
              loaded: true,
              programId: current.programId,
              source: current.source,
              loadedAt: current.loadedAt,
              inScope: current.inScope,
              outOfScope: current.outOfScope,
              allowedTestTypes: current.allowedTestTypes,
              auditLog: AUDIT_LOG,
            }),
          },
        ],
      };
    }

    if (name === "scope_check") {
      const result = evaluate(args.url);
      audit({ tool: "scope_check", url: args.url, allowed: result.allowed, reason: result.reason });
      return { content: [{ type: "text", text: text(result) }] };
    }

    if (name === "scope_list_files") {
      let files = [];
      try {
        files = fs
          .readdirSync(SCOPE_DIR)
          .filter((f) => f.endsWith(".json"))
          .sort();
      } catch (e) {
        throw new Error(`cannot read SCOPE_DIR ${SCOPE_DIR}: ${e.message}`);
      }
      return { content: [{ type: "text", text: text({ scopeDir: SCOPE_DIR, files }) }] };
    }

    if (name === "guarded_fetch") {
      const method = String(args.method || "GET").toUpperCase();
      const idempotent = method === "GET" || method === "HEAD" || method === "OPTIONS";
      if (!idempotent && !ALLOW_MUTATING) {
        audit({ tool: "guarded_fetch", url: args.url, method, allowed: false, reason: "mutating method disabled" });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Refused: ${method} is state-changing. Set SCOPE_ALLOW_MUTATING=1 and re-check the engagement rules before enabling it.`,
            },
          ],
        };
      }

      let url = String(args.url);
      let res;
      let hops = 0;
      const maxHops = 4;
      const maxBytes = Math.min(Number(args.maxBytes) || 1_048_576, 8_388_608);

      while (true) {
        const gate = evaluate(url);
        audit({ tool: "guarded_fetch", url, method, hop: hops, allowed: gate.allowed, reason: gate.reason });
        if (!gate.allowed) {
          return { isError: true, content: [{ type: "text", text: `Blocked by scope: ${gate.reason} (${url})` }] };
        }
        res = await fetch(url, {
          method,
          headers: args.headers || {},
          body: idempotent ? undefined : args.body,
          redirect: "manual",
          signal: AbortSignal.timeout(30_000),
        });
        const loc = res.headers.get("location");
        if (res.status >= 300 && res.status < 400 && loc) {
          hops += 1;
          if (hops > maxHops) throw new Error("too many redirects");
          url = new URL(loc, url).toString();
          continue;
        }
        break;
      }

      const buf = Buffer.from(await res.arrayBuffer());
      const body = buf.subarray(0, maxBytes).toString("utf8");
      const out = {
        url,
        status: res.status,
        statusText: res.statusText,
        redirected: res.redirected,
        headers: Object.fromEntries(res.headers),
        bytes: buf.length,
        truncated: buf.length > maxBytes,
        body,
      };
      return { content: [{ type: "text", text: text(out) }] };
    }

    throw new Error(`unknown tool: ${name}`);
  } catch (error) {
    return { isError: true, content: [{ type: "text", text: `Error: ${error?.message || error}` }] };
  }
});

if (process.env.SCOPE_FILE) {
  try {
    current = loadScopeFile(process.env.SCOPE_FILE);
  } catch (e) {
    console.error(`[scope-broker] failed to load SCOPE_FILE: ${e.message}`);
  }
}

await server.connect(new StdioServerTransport());
