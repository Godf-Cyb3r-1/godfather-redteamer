"""Target nature registration and nature-specific testing guidance.

Every engagement must be registered as one of three natures:

- ``real``: a production / real-world application.
- ``intentionally_vuln``: a deliberately vulnerable lab or training application.
- ``ctf``: a CTF / challenge target.

The nature is stored in the scope (and mirrored in config), shown to the agent
in every system prompt, and drives the analyst's testing path.
"""

from __future__ import annotations

from typing import Any

TARGET_NATURES = ("real", "intentionally_vuln", "ctf")

TARGET_NATURE_LABELS = {
    "real": "Real application",
    "intentionally_vuln": "Intentionally vulnerable app",
    "ctf": "CTF / challenge",
}

TARGET_NATURE_ALIASES = {
    "real": "real",
    "production": "real",
    "prod": "real",
    "live": "real",
    "intentionally_vuln": "intentionally_vuln",
    "intentionally_vulnerable": "intentionally_vuln",
    "intentional_vuln": "intentionally_vuln",
    "intentional_vulnerable": "intentionally_vuln",
    "vuln_app": "intentionally_vuln",
    "vulnerable_app": "intentionally_vuln",
    "vulnerable_application": "intentionally_vuln",
    "intentionally_vulnerable_app": "intentionally_vuln",
    "intentionally vulnerable app": "intentionally_vuln",
    "vulnerable": "intentionally_vuln",
    "lab": "intentionally_vuln",
    "training": "intentionally_vuln",
    "ctf": "ctf",
    "ctf_based": "ctf",
    "challenge": "ctf",
    "ctf_challenge": "ctf",
}

TARGET_NATURE_GUIDES = {
    "real": """TARGET NATURE: real application (production-like)
- Treat every request as touching a real system. Use conservative, high-signal, low-footprint validation.
- Prioritize authentication, session handling, authorization boundaries, certificate/mTLS primary auth, business logic, exposed APIs, secrets/config leaks, and verified version-specific issues.
- Avoid noisy brute force, broad destructive fuzzing, or high-volume floods. Confirm each finding with minimal reproducible evidence and stop probing an affected flow once proven.
- If the application requires a client certificate as primary authentication, use the configured client_cert / client_key; http_request presents it automatically. Use auth_compare / auth_matrix where certificate identities differ.""",
    "intentionally_vuln": """TARGET NATURE: intentionally vulnerable application (lab / training)
- This target exists to be tested and exploited. Pursue broad, aggressive OWASP/API coverage.
- Exercise the full active surface: injection/SSTI, SQLi/XSS, auth/session/authorization/IDOR/BOLA/BOPLA, mass assignment, SSRF, XXE, upload, deserialization, state/race conditions, cache/deception, parser/encoding tricks, API versions, hidden endpoints, and known vulnerabilities.
- Use the specialized probes (input_probe, ssti_probe, orm_probe, state_probe, ssrf_probe, xxe_probe, upload_probe, deserialization_probe, auth_matrix, id_enumerate, chain_execute) and chain primitives to maximum demonstrable impact.
- Validate every finding with evidence and exact reproduction; do not stop at informational observations.""",
    "ctf": """TARGET NATURE: CTF / challenge
- Optimize for the objective/flag: look first for challenge artifacts, source/config/backup leaks, encoding/parser tricks, auth bypasses, IDOR, injection, deserialization, and intended or unintended shortcuts.
- Recover objective markers (FLAG{...}, CTF{...}, secret{...}) and record a confirmed impact finding immediately.
- Move fast through chains; use id_enumerate, source maps, artifact analysis, and direct exploit paths. Keep evidence for every confirmed step.""",
}


def normalize_target_nature(value: Any, default: str | None = "real") -> str:
    raw = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not raw:
        if default is None:
            raise ValueError(
                "target_nature is required: choose one of " + ", ".join(TARGET_NATURES)
            )
        raw = default
    raw = TARGET_NATURE_ALIASES.get(raw, raw)
    if raw not in TARGET_NATURES:
        raise ValueError(
            f"invalid target_nature {value!r}; choose one of: {', '.join(TARGET_NATURES)}"
        )
    return raw


def target_nature_label(value: Any) -> str:
    nature = normalize_target_nature(value)
    return TARGET_NATURE_LABELS[nature]


def target_nature_guide(value: Any) -> str:
    nature = normalize_target_nature(value)
    return TARGET_NATURE_GUIDES[nature]
