"""Security properties that generate test obligations from the world graph."""

from __future__ import annotations

from dataclasses import dataclass

from ..world import schema


@dataclass(frozen=True)
class Property:
    key: str
    description: str
    applies_to: tuple[str, ...]
    dimensions: tuple[str, ...]
    base_priority: float
    test_hint: str


PROPERTIES: dict[str, Property] = {
    "authz.object": Property(
        key="authz.object",
        description="Object-level authorization: a principal must not act on another owner's object.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("principal", "ownership", "tenant"),
        base_priority=8,
        test_hint="Request the object as a different principal/tenant and compare.",
    ),
    "authz.field": Property(
        key="authz.field",
        description="Field-level authorization: response fields must match the caller's privilege.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("principal", "field"),
        base_priority=6,
        test_hint="Compare every response field across roles; flag internal-only fields.",
    ),
    "authz.function": Property(
        key="authz.function",
        description="Function-level authorization: privileged actions must not be reachable by lower roles.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("principal", "role"),
        base_priority=7,
        test_hint="Call admin/manage/export endpoints with a member/viewer session.",
    ),
    "tenant.isolation": Property(
        key="tenant.isolation",
        description="Objects and side effects must not cross tenant boundaries.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("tenant", "ownership"),
        base_priority=9,
        test_hint="Use an object from tenant B with a principal from tenant A.",
    ),
    "input.mass_assignment": Property(
        key="input.mass_assignment",
        description="Writable fields must not include privilege or billing attributes.",
        applies_to=(schema.ENDPOINT, schema.PARAMETER),
        dimensions=("principal", "field"),
        base_priority=6,
        test_hint="Add role/tenant/owner/price/status fields to create/update bodies.",
    ),
    "input.injection": Property(
        key="input.injection",
        description="Parameter values must not reach a dangerous sink without context-appropriate handling.",
        applies_to=(schema.PARAMETER,),
        dimensions=("location", "encoding"),
        base_priority=6,
        test_hint="Fuzz the parameter in its actual context and compare responses.",
    ),
    "input.ssti": Property(
        key="input.ssti",
        description="Template expressions in user-controlled values must not be evaluated server-side.",
        applies_to=(schema.PARAMETER,),
        dimensions=("location", "encoding"),
        base_priority=7,
        test_hint="Send template arithmetic/error polyglots and look for evaluated results or engine errors.",
    ),
    "data.orm_leak": Property(
        key="data.orm_leak",
        description="Filter/search/sort parameters must not expose ORM model fields or hidden data through errors or response differences.",
        applies_to=(schema.PARAMETER,),
        dimensions=("field",),
        base_priority=6,
        test_hint="Send candidate field names to filter/sort/search parameters and compare status, length, errors, and JSON keys.",
    ),
    "input.ssrf": Property(
        key="input.ssrf",
        description="URL-like parameters must not fetch localhost, metadata, or file resources.",
        applies_to=(schema.PARAMETER,),
        dimensions=("location",),
        base_priority=7,
        test_hint="Send localhost/metadata/file candidates and compare responses.",
    ),
    "input.xxe": Property(
        key="input.xxe",
        description="XML parsers must not resolve external entities.",
        applies_to=(schema.ENDPOINT,),
        dimensions=(),
        base_priority=7,
        test_hint="Send an XML external-entity marker and inspect the response.",
    ),
    "upload.insecure": Property(
        key="upload.insecure",
        description="Upload endpoints must validate type/content and serve safely.",
        applies_to=(schema.ENDPOINT,),
        dimensions=(),
        base_priority=6,
        test_hint="Upload a benign SVG/HTML marker and inspect the stored response.",
    ),
    "input.deserialization": Property(
        key="input.deserialization",
        description="Serialized input must not be parsed into dangerous object graphs.",
        applies_to=(schema.ENDPOINT,),
        dimensions=(),
        base_priority=6,
        test_hint="Send language-specific serialized markers and inspect parser errors.",
    ),
    "state.idempotency": Property(
        key="state.idempotency",
        description="Replaying a state-changing request must not duplicate its effect.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("state", "concurrency"),
        base_priority=5,
        test_hint="Send the same write twice; inspect side effects and idempotency keys.",
    ),
    "state.transition": Property(
        key="state.transition",
        description="Workflow transitions must enforce guards and ordering.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("state", "role"),
        base_priority=6,
        test_hint="Call transitions out of order, replay them, or change role mid-flow.",
    ),
    "auth.csrf": Property(
        key="auth.csrf",
        description="State-changing browser flows must bind the request to the user's session with an unpredictable token.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("session", "origin"),
        base_priority=6,
        test_hint="Submit the form with and without the extracted CSRF token and compare.",
    ),
    "auth.session": Property(
        key="auth.session",
        description="Authentication must rotate or bind the session identifier and must not accept a planted pre-auth session.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("session", "identity"),
        base_priority=6,
        test_hint="Plant a pre-auth session cookie, log in, and check whether it survives.",
    ),
    "auth.mfa": Property(
        key="auth.mfa",
        description="MFA/OTP verification must reject empty, placeholder, replayed, and brute-forced codes.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("factor", "rate"),
        base_priority=7,
        test_hint="Send empty/placeholder codes and replay a valid code if one is available.",
    ),
    "oauth.redirect": Property(
        key="oauth.redirect",
        description="OAuth/OIDC authorize endpoints must exact-match registered redirect URIs.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("redirect_uri", "client"),
        base_priority=8,
        test_hint="Try attacker host, userinfo, suffix, and scheme-relative redirect_uri variants.",
    ),
    "auth.sso": Property(
        key="auth.sso",
        description="SAML assertions must be signed, audience-restricted, and bound to the request.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("signature", "audience"),
        base_priority=8,
        test_hint="Read metadata and POST an unsigned marker assertion to the ACS.",
    ),
    "transport.http2": Property(
        key="transport.http2",
        description="HTTP/2 support and upgrade handling must not desynchronize the front end.",
        applies_to=(schema.SERVICE,),
        dimensions=(),
        base_priority=3,
        test_hint="Check ALPN h2, SETTINGS, and h2c upgrade handling.",
    ),
    "recon.sourcemap": Property(
        key="recon.sourcemap",
        description="Published JavaScript source maps must not expose source, routes, or secrets.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("artifact",),
        base_priority=4,
        test_hint="Fetch the .map file and inspect sources, routes, and secret indicators.",
    ),
    "cloud.bucket": Property(
        key="cloud.bucket",
        description="Object-storage buckets must not allow anonymous listing or reads.",
        applies_to=(schema.HOST,),
        dimensions=("provider",),
        base_priority=5,
        test_hint="Check S3/GCS/Azure endpoints for anonymous listing.",
    ),
    "recon.passive_dns": Property(
        key="recon.passive_dns",
        description="Every domain must have a passive-DNS and certificate-transparency inventory.",
        applies_to=(schema.HOST,),
        dimensions=("surface",),
        base_priority=4,
        test_hint="Query CT and DNS-over-HTTPS for historical names and records.",
    ),
    "cache.deception": Property(
        key="cache.deception",
        description="Authenticated responses must not be cached under an attacker-controlled key.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("principal", "path"),
        base_priority=5,
        test_hint="Append static-looking path/query suffixes and check cache headers.",
    ),
    "http.method": Property(
        key="http.method",
        description="Method handling must not bypass authorization or mutate unexpectedly.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("method",),
        base_priority=4,
        test_hint="Try HEAD/OPTIONS/TRACE and method override headers.",
    ),
    "data.exposure": Property(
        key="data.exposure",
        description="Responses must not expose fields the UI does not need or the caller may not see.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("principal", "field"),
        base_priority=6,
        test_hint="Diff the API response against the UI fields for each role.",
    ),
    "transport.tls": Property(
        key="transport.tls",
        description="TLS configuration must be valid and modern.",
        applies_to=(schema.SERVICE,),
        dimensions=(),
        base_priority=3,
        test_hint="Check certificate validity, SANs, protocol version, and cipher.",
    ),
    "recon.coverage": Property(
        key="recon.coverage",
        description="Every reachable host must have its surface mapped.",
        applies_to=(schema.HOST,),
        dimensions=("surface",),
        base_priority=3,
        test_hint="Enumerate services, endpoints, parameters, and versions.",
    ),
    "race.condition": Property(
        key="race.condition",
        description="Concurrent requests must not violate limits, balances, or state guards.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("concurrency", "state"),
        base_priority=5,
        test_hint="Send synchronized parallel requests and inspect side effects.",
    ),
    "business.invariant": Property(
        key="business.invariant",
        description="Business invariants (price, quota, balance, inventory) must hold across flows.",
        applies_to=(schema.ENDPOINT,),
        dimensions=("state", "role"),
        base_priority=7,
        test_hint="Exercise the flow with boundary values and check conservation.",
    ),
}

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

HIGH_VALUE_PATH_HINTS = (
    "admin",
    "internal",
    "manage",
    "export",
    "report",
    "billing",
    "invoice",
    "payment",
    "user",
    "account",
    "invite",
    "transfer",
    "role",
    "permission",
    "token",
    "reset",
    "webhook",
    "order",
    "receipt",
    "transaction",
    "profile",
    "dashboard",
    "password",
)


def applicable(property_key: str, node_type: str) -> bool:
    prop = PROPERTIES.get(property_key)
    return bool(prop and node_type in prop.applies_to)
