---
name: authz-matrix
description: Test object, field, function, and tenant authorization as a matrix instead of one-off IDOR guesses.
tags: authorization, idor, tenant, bola
---

# Authorization matrix

Goal: find the authorization cell that the UI never exercises.

## Build the matrix

Rows: principals (anonymous, viewer, member, billing, admin, support, cross-tenant).
Columns: resources (objects, fields, actions, bulk operations).
Cells: allowed / denied / unknown.

For each endpoint that takes an object identifier:

1. Identify the object type and ownership model.
2. Create or obtain two objects in different tenants/accounts.
3. Request object A with principal B; request object B with principal A.
4. Compare status, body, and fields. A 200 with empty data is not automatically safe.
5. Repeat for nested resources (`/orgs/{id}/members/{uid}`) and bulk endpoints.
6. Test field-level exposure: does the response include internal IDs, emails, roles, tokens, or billing data the caller should not see?
7. Test write-side mass assignment: add `role`, `tenant_id`, `owner_id`, `is_admin`, `price`, `status` to update bodies.

## High-value corners

- exports and reports (often reuse a different authorization path)
- background jobs and async results
- soft-deleted and archived objects
- admin impersonation and support tooling
- GraphQL node IDs and nested resolvers
- WebSocket channels and subscriptions
- signed URLs and attachment downloads
- invite/accept and transfer flows

## Evidence

For every confirmed cell, capture the request/response pair, the principal identities, and the exact object ownership. Record the finding with the minimum proof; do not dump unrelated user data.
