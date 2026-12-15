---
name: state-machine
description: Infer multi-step workflows and test transitions, replay, partial states, and races.
tags: business-logic, state, race, workflow
---

# State-machine testing

Goal: find the transition the product assumes you will not take.

## Infer the machine

From the UI, API schema, and captured traffic traces, list:

- states: created, invited, pending, active, suspended, deleted
- transitions: invite, accept, verify, upgrade, transfer, cancel, restore
- guards: role, tenant, payment, email ownership, MFA, expiry
- side effects: email, credit, quota, ledger, audit log

Build a graph of `state -> transition -> state` and note which principal can trigger each edge.

## Test the edges

1. Out-of-order: call accept before invite, cancel after activate, restore after purge.
2. Replay: submit the same transition twice with the same token/idempotency key.
3. Partial state: interrupt after the side effect but before the response; retry.
4. Race: two concurrent accepts/transfers/redemptions against the same object.
5. Role change mid-flow: change the actor's role or tenant between steps.
6. Expiry: use an expired invite, reset token, or signed URL.
7. Cross-tenant: apply a transition to an object in another tenant.

## Invariants to check

- single use: tokens and invites are consumed once
- monotonicity: terminal states do not move backward
- conservation: credits, balance, quota, and inventory are preserved
- authorization: the actor still has permission at the final step
- audit: sensitive transitions produce a record

Record a finding only when the invariant violation is reproducible and has impact. A failed transition with no side effect is usually not a finding.
