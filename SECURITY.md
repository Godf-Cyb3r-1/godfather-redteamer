# Security policy

RedLoop is a testing tool for **authorized** security work. Using it against systems without explicit written permission may be illegal and is not supported.

## Scope is not a sandbox

The scope gate prevents the harness's HTTP, DNS, port, and TLS tools from touching out-of-scope targets. It does **not** sandbox the operator host:

- `shell` runs with the operator's OS authority. Commands mentioning an in-scope target are denied by default (`--allow-shell-network` overrides), but the shell is still not a network sandbox.
- MCP servers are separate trusted processes and are not automatically scope-checked.
- Auth-flow, FSM, protocol, bucket, source-map, and APK tools still honor the scope gate; APK URL downloads re-check redirects, and direct socket/HTTP2 probe paths re-check resolved IPs. They are active probes against a target, not a sandbox.
- `instabox_shell` runs commands on a remote InstaBox machine. That machine is outside the local scope gate and filesystem sandbox; treat it as an isolated lab host and keep its API key out of the repo.
- Evidence redaction is best-effort, not a guarantee.

Run RedLoop in a disposable VM or container for untrusted targets, and keep backups.

## Reporting a harness vulnerability

If you find a security issue in RedLoop itself, do not open a public issue with exploit details. Contact the maintainer privately through the repository's security advisory feature or the contact listed on the GitHub profile.

Include:

- affected version/commit
- a minimal reproduction
- impact
- suggested fix, if known

## Token and credential hygiene

- Never commit API keys, session cookies, or provider tokens.
- Use `REDLOOP_API_KEY`, `api_key_file`, or your OS keychain.
- Review evidence before sharing; redaction is best-effort.
- Rotate any token that has been pasted into a chat, issue, or log.
