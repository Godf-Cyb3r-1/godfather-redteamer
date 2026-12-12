---
name: chain-analysis
description: Compose low-severity observations into high-impact attack chains and validate each edge.
tags: chaining, impact, attack-path
---

# Chain analysis

Goal: find the path that individual scanners miss because each step looks minor.

## Represent capabilities, not findings

After each observation, ask: what can the attacker now do?

- read an object id
- obtain a token or session
- reach an internal URL
- write a file
- change a role
- bypass a rate limit
- control a cache key
- trigger an email or webhook

Each capability is a node. An exploit is an edge that converts one capability set into another.

## Candidate chains

- info leak -> object id -> IDOR -> password reset token -> account takeover
- open redirect -> OAuth code theft -> account link -> takeover
- SSRF -> cloud metadata -> credential -> storage bucket -> customer data
- cache deception -> authenticated JSON -> PII
- race -> double spend -> ledger inconsistency
- mass assignment -> role escalation -> admin action
- parser differential -> WAF bypass -> injection sink
- stale DNS/cloud asset -> subdomain takeover -> cookie/OAuth scope

## Validate every edge

A chain is only a finding when each edge is evidenced. Mark unsupported edges as hypotheses. Test the chain end-to-end at least once, or report the strongest supported prefix and the missing edge.

Prefer a confirmed three-step chain over a speculative five-step story. Impact comes from the final capability, not the number of steps.
