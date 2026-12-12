---
name: recon-coverage
description: Build a complete in-scope surface inventory and track what is still unknown instead of counting URLs.
tags: recon, coverage, discovery
---

# Recon and coverage

Goal: know what exists, what is reachable, and what you have not tested.

## Build the inventory

1. Resolve every in-scope domain with `dns_lookup`; record addresses and canonical names.
2. Use `tls_info` on exposed TLS ports; record SANs, issuer, and expiry.
3. Use `port_check` on a bounded port set; record open ports, not just HTTP.
4. Fetch roots and obvious discovery paths with `http_request`; save evidence.
5. Record every discovered host, endpoint, parameter, and technology as an observation.
6. Do not test a host that is not in `scope_status`.

## Expand the edge, not the middle

Mature programs have already tested the homepage. Prioritize:

- API versions, legacy paths, mobile endpoints, GraphQL, WebSocket
- exports, reports, bulk endpoints, imports, background jobs
- admin, support, billing, invite, transfer, and settings flows
- staging, debug, metrics, and health surfaces that resolve in scope
- third-party integrations, webhooks, OAuth callbacks, and signed URLs

## Coverage obligations

For every discovered endpoint, create obligations:

- role × object ownership × tenant × method × content type
- response-field exposure per role
- state-changing replay and idempotency
- parser/proxy differentials for the same semantic input
- rate-limit and quota behavior

Mark each obligation `open`, `running`, `covered`, `blocked`, `inconclusive`, or `na`. Never report an endpoint as "done" just because one request returned 200.

## Stop conditions

Stop expanding when new hosts/endpoints per 50 actions falls below your threshold, or when the remaining open obligations have lower expected value than the budget cost. Report coverage dimensions, not "100% complete".
