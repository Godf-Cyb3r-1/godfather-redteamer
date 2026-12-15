---
name: evidence-discipline
description: Capture minimal, redacted, reproducible evidence and keep the finding store trustworthy.
tags: evidence, reporting, validation
---

# Evidence discipline

Goal: every confirmed finding can be reproduced by someone else without leaking secrets.

## Capture

1. Capture the traffic with the configured MCP browser/traffic servers (Playwright, Chrome DevTools, MITM Studio) and save a transcript with `capture_evidence`.
2. Add a short label that states the claim, not the payload.
3. Use `capture_evidence` for text, files, or notes that are not HTTP.
4. Record the evidence id on the finding with `record_finding`.
5. Keep the smallest proof: one request that shows the boundary crossing.

## Redact

- Never paste real cookies, bearer tokens, API keys, passwords, or private keys into notes.
- The harness redacts common headers and keys by default; still review before sharing.
- Replace other users' PII with synthetic markers or partial values.
- Do not exfiltrate real data to prove impact. Use a canary or a count.

## Validate

Before marking a finding `confirmed`:

- reproduce from a clean session
- confirm the actor, object ownership, and tenant
- show the before/after state or the data that should not be visible
- check that the behavior is not expected for the role
- record the exact steps, not a narrative

If reproduction fails, downgrade to `hypothesis` and say what is missing. A false positive costs more trust than a missed low-severity bug.
