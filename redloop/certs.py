"""Client-certificate PEM provisioning, runtime paths, and environment.

Uploaded/configured client-certificate bundles are stored under
``<REDLOOP_HOME>/certs/<name>/`` with private permissions.  For every run that
configures ``client_cert``/``client_key`` the files are materialized into a
content-addressed runtime directory and exposed through stable environment
variables and a read-only Docker mount at ``/redloop-certs`` so the agent can
use the same certificate paths with any MCP server or sandboxed CLI tool.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
from pathlib import Path
from typing import Any

from .util import ensure_dir, iso_ts, sha256_text

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,48}$")
CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----"
)
KEY_BEGIN_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
KEY_END_RE = re.compile(
    r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
CONTAINER_CERT_DIR = "/redloop-certs"
CERT_FILE = "client-cert.pem"
KEY_FILE = "client-key.pem"
CA_FILE = "ca.pem"
PASSWORD_FILE = "key.pass"


def certs_root(home: Path | str) -> Path:
    return Path(home).expanduser() / "certs"


def _validate_name(name: str) -> str:
    name = str(name or "").strip() or "default"
    if not NAME_RE.match(name):
        raise ValueError(
            "certificate bundle name must start with a letter/number and use only letters, digits, '.', '_' or '-'"
        )
    return name


def validate_pem_bundle(cert_pem: str, key_pem: str, ca_pem: str = "") -> None:
    cert = str(cert_pem or "").strip()
    key = str(key_pem or "").strip()
    ca = str(ca_pem or "").strip()
    if not cert:
        raise ValueError("client certificate PEM is required")
    if not key:
        raise ValueError("client private key PEM is required")
    if not CERT_BLOCK_RE.search(cert):
        raise ValueError("client certificate must contain a PEM CERTIFICATE block")
    if not KEY_BEGIN_RE.search(key) or not KEY_END_RE.search(key):
        raise ValueError("client private key must be a PEM private key block")
    if ca and not CERT_BLOCK_RE.search(ca):
        raise ValueError("CA bundle must contain a PEM CERTIFICATE block")


def _write_private(path: Path, data: str | bytes) -> None:
    ensure_dir(path.parent)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _remove_if_exists(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass


def bundle_info(home: Path | str, name: str) -> dict[str, Any]:
    home = Path(home).expanduser()
    name = _validate_name(name)
    bundle_dir = certs_root(home) / name
    meta_path = bundle_dir / "bundle.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"certificate bundle not found: {name}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    cert_path = bundle_dir / CERT_FILE
    key_path = bundle_dir / KEY_FILE
    ca_path = bundle_dir / CA_FILE
    pass_path = bundle_dir / PASSWORD_FILE
    if not cert_path.is_file() or not key_path.is_file():
        raise FileNotFoundError(f"certificate bundle is incomplete: {name}")
    return {
        "name": name,
        "created_at": meta.get("created_at") or "",
        "updated_at": meta.get("updated_at") or "",
        "dir": str(bundle_dir),
        "cert": str(cert_path),
        "key": str(key_path),
        "ca": str(ca_path) if ca_path.is_file() else "",
        "key_password_file": str(pass_path) if pass_path.is_file() else "",
        "has_ca": ca_path.is_file(),
        "has_password": pass_path.is_file(),
        "source": meta.get("source") or "",
        "cert_sha256": meta.get("cert_sha256") or "",
        "key_sha256": meta.get("key_sha256") or "",
        "exists": True,
    }


def list_bundles(home: Path | str) -> list[dict[str, Any]]:
    base = certs_root(Path(home).expanduser())
    if not base.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    for child in sorted(base.iterdir()):
        if not child.is_dir() or not (child / "bundle.json").is_file():
            continue
        try:
            rows.append(bundle_info(home, child.name))
        except Exception:
            continue
    return rows


def get_bundle(home: Path | str, name: str) -> dict[str, Any]:
    return bundle_info(home, name)


def provision_bundle(
    home: Path | str,
    name: str = "default",
    cert_pem: str = "",
    key_pem: str = "",
    ca_pem: str = "",
    key_password: str = "",
    source: str = "upload",
) -> dict[str, Any]:
    home = Path(home).expanduser()
    name = _validate_name(name)
    cert_text = str(cert_pem or "").strip()
    key_text = str(key_pem or "").strip()
    ca_text = str(ca_pem or "").strip()
    validate_pem_bundle(cert_text, key_text, ca_text)
    bundle_dir = ensure_dir(certs_root(home) / name)
    try:
        bundle_dir.chmod(0o700)
    except OSError:
        pass
    _write_private(bundle_dir / CERT_FILE, cert_text + "\n")
    _write_private(bundle_dir / KEY_FILE, key_text + "\n")
    if ca_text:
        _write_private(bundle_dir / CA_FILE, ca_text + "\n")
    else:
        _remove_if_exists(bundle_dir / CA_FILE)
    password = str(key_password or "")
    if password:
        _write_private(bundle_dir / PASSWORD_FILE, password)
    else:
        _remove_if_exists(bundle_dir / PASSWORD_FILE)
    now = iso_ts()
    meta = {
        "name": name,
        "created_at": now,
        "updated_at": now,
        "source": str(source or "upload"),
        "has_ca": bool(ca_text),
        "has_password": bool(password),
        "cert_sha256": sha256_text(cert_text),
        "key_sha256": sha256_text(key_text),
    }
    meta_path = bundle_dir / "bundle.json"
    existed = meta_path.is_file()
    if existed:
        try:
            old = json.loads(meta_path.read_text(encoding="utf-8"))
            if old.get("created_at"):
                meta["created_at"] = old["created_at"]
        except Exception:
            pass
    _write_private(meta_path, json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return bundle_info(home, name)


def delete_bundle(home: Path | str, name: str) -> bool:
    home = Path(home).expanduser()
    name = _validate_name(name)
    bundle_dir = certs_root(home) / name
    if not bundle_dir.is_dir():
        return False
    shutil.rmtree(bundle_dir, ignore_errors=True)
    return True


def _resolve_path(raw: str, workspace: Any) -> Path:
    path = Path(str(raw).strip()).expanduser()
    if not path.is_absolute():
        path = (Path(workspace).expanduser() / path).resolve()
    else:
        path = path.resolve()
    return path


def _bytes_digest(*parts: bytes) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(part or b"")
        h.update(b"\x00")
    return h.hexdigest()


def runtime_bundle_for_config(config: Any) -> dict[str, Any]:
    """Resolve configured client-cert paths into stable runtime paths + env."""
    home = Path(config.home).expanduser()
    cert_raw = str(getattr(config, "client_cert", "") or "").strip()
    key_raw = str(getattr(config, "client_key", "") or "").strip()
    ca_raw = str(getattr(config, "client_ca", "") or "").strip()
    if not cert_raw and not key_raw:
        return {"active": False}
    workspace = getattr(config, "workspace", ".") or "."
    cert_src = _resolve_path(cert_raw, workspace) if cert_raw else None
    key_src = _resolve_path(key_raw, workspace) if key_raw else None
    ca_src = _resolve_path(ca_raw, workspace) if ca_raw else None
    missing: list[str] = []
    if cert_src is not None and not cert_src.is_file():
        missing.append(f"client_cert={cert_src}")
    if key_src is not None and not key_src.is_file():
        missing.append(f"client_key={key_src}")
    if ca_src is not None and not ca_src.is_file():
        missing.append(f"client_ca={ca_src}")
    if cert_src is None:
        missing.append("client_cert is empty")
    if key_src is None:
        missing.append("client_key is empty")
    if missing:
        return {"active": False, "error": "missing or invalid certificate configuration: " + "; ".join(missing)}
    assert cert_src is not None and key_src is not None
    try:
        cert_bytes = cert_src.read_bytes()
        key_bytes = key_src.read_bytes()
        ca_bytes = ca_src.read_bytes() if ca_src is not None else b""
    except OSError as exc:
        return {"active": False, "error": f"could not read certificate files: {exc}"}
    password = str(getattr(config, "client_key_password", "") or "")
    source_bundle_name = ""
    source_bundle_meta: dict[str, Any] = {}
    if cert_src.parent == key_src.parent and (cert_src.parent / "bundle.json").is_file():
        try:
            source_bundle_meta = json.loads((cert_src.parent / "bundle.json").read_text(encoding="utf-8"))
            source_bundle_name = str(source_bundle_meta.get("name") or cert_src.parent.name)
        except Exception:
            source_bundle_name = cert_src.parent.name
        if not password:
            bundled_pass = cert_src.parent / PASSWORD_FILE
            if bundled_pass.is_file():
                try:
                    password = bundled_pass.read_text(encoding="utf-8")
                except OSError:
                    password = ""
    elif not password:
        sibling_pass = key_src.parent / PASSWORD_FILE
        if sibling_pass.is_file():
            try:
                password = sibling_pass.read_text(encoding="utf-8")
            except OSError:
                password = ""
    digest = _bytes_digest(cert_bytes, key_bytes, ca_bytes, password.encode("utf-8"))
    runtime_dir = ensure_dir(certs_root(home) / f"runtime-{digest[:12]}")
    try:
        runtime_dir.chmod(0o700)
    except OSError:
        pass
    cert_path = runtime_dir / CERT_FILE
    key_path = runtime_dir / KEY_FILE
    ca_path = runtime_dir / CA_FILE
    pass_path = runtime_dir / PASSWORD_FILE
    _write_private(cert_path, cert_bytes)
    _write_private(key_path, key_bytes)
    if ca_bytes:
        _write_private(ca_path, ca_bytes)
    else:
        _remove_if_exists(ca_path)
    if password:
        _write_private(pass_path, password)
    else:
        _remove_if_exists(pass_path)
    local = {
        "dir": str(runtime_dir),
        "cert": str(cert_path),
        "key": str(key_path),
        "ca": str(ca_path) if ca_bytes else "",
        "key_password_file": str(pass_path) if password else "",
        "has_password": bool(password),
        "source_cert": str(cert_src),
        "source_key": str(key_src),
        "source_ca": str(ca_src) if ca_src is not None else "",
    }
    container = {
        "dir": CONTAINER_CERT_DIR,
        "cert": f"{CONTAINER_CERT_DIR}/{CERT_FILE}",
        "key": f"{CONTAINER_CERT_DIR}/{KEY_FILE}",
        "ca": f"{CONTAINER_CERT_DIR}/{CA_FILE}" if ca_bytes else "",
        "key_password_file": f"{CONTAINER_CERT_DIR}/{PASSWORD_FILE}" if password else "",
    }
    local_env = {
        "REDLOOP_CERT_DIR": local["dir"],
        "REDLOOP_CLIENT_CERT": local["cert"],
        "REDLOOP_CLIENT_KEY": local["key"],
    }
    if local["ca"]:
        local_env["REDLOOP_CLIENT_CA"] = local["ca"]
    if password:
        local_env["REDLOOP_CLIENT_KEY_PASSWORD_FILE"] = local["key_password_file"]
        local_env["REDLOOP_CLIENT_KEY_PASSWORD"] = password
    container_env = {
        "REDLOOP_CERT_DIR": container["dir"],
        "REDLOOP_CLIENT_CERT": container["cert"],
        "REDLOOP_CLIENT_KEY": container["key"],
    }
    if container["ca"]:
        container_env["REDLOOP_CLIENT_CA"] = container["ca"]
    if password:
        container_env["REDLOOP_CLIENT_KEY_PASSWORD_FILE"] = container["key_password_file"]
        container_env["REDLOOP_CLIENT_KEY_PASSWORD"] = password
    return {
        "active": True,
        "name": source_bundle_name or "custom",
        "digest": digest[:12],
        "local": local,
        "container": container,
        "local_env": local_env,
        "container_env": container_env,
        "has_ca": bool(ca_bytes),
        "has_password": bool(password),
    }


def sanitize_runtime(runtime: dict[str, Any]) -> dict[str, Any]:
    """Safe runtime summary for tool output / API (no secret values)."""
    if not runtime.get("active"):
        return {"active": False, "error": runtime.get("error") or ""}
    return {
        "active": True,
        "name": runtime.get("name") or "",
        "local": {
            key: value
            for key, value in (runtime.get("local") or {}).items()
            if key in {"dir", "cert", "key", "ca", "key_password_file", "has_password", "source_cert", "source_key", "source_ca"}
        },
        "container": dict(runtime.get("container") or {}),
        "env_names": sorted((runtime.get("local_env") or {}).keys()),
    }


def cert_prompt_block(config_or_runtime: Any) -> str:
    """Return a prompt section with provisioned cert paths and env names."""
    if isinstance(config_or_runtime, dict) and "active" in config_or_runtime:
        runtime = config_or_runtime
    else:
        runtime = runtime_bundle_for_config(config_or_runtime)
    if not runtime.get("active"):
        error = runtime.get("error")
        if error:
            return (
                "\n\nCERTIFICATE AUTH PROVISIONING (client certificate / mTLS)\n"
                f"WARNING: certificate auth is configured but unusable: {error}\n"
                "Provision/upload valid PEM files in the Web UI TLS / Cert Auth tab, via `redloop certs add`, "
                "or configure `client_cert`/`client_key`/`client_ca` paths."
            )
        return ""
    local = runtime.get("local") or {}
    container = runtime.get("container") or {}
    lines = [
        "CERTIFICATE AUTH PROVISIONING (client certificate / mTLS)",
        f"Provisioned bundle: {runtime.get('name') or 'custom'}",
        "Stable paths and environment variables are provisioned for EVERY tool call. Use them anywhere target/tool "
        "auth requires a client certificate; do not hardcode other paths or embed key contents in prompts/evidence.",
        "Local paths (shell / MCP servers receive these env vars automatically):",
        f"  REDLOOP_CERT_DIR={local.get('dir')}",
        f"  REDLOOP_CLIENT_CERT={local.get('cert')}",
        f"  REDLOOP_CLIENT_KEY={local.get('key')}",
    ]
    if local.get("ca"):
        lines.append(f"  REDLOOP_CLIENT_CA={local.get('ca')}")
    if runtime.get("has_password"):
        lines.append(f"  REDLOOP_CLIENT_KEY_PASSWORD_FILE={local.get('key_password_file')}")
        lines.append("  REDLOOP_CLIENT_KEY_PASSWORD is set in the environment (value intentionally not shown).")
    lines.extend(
        [
            "Docker sandbox paths (`sandboxed_shell(backend=\"docker\")` mounts the certificate directory read-only at /redloop-certs):",
            f"  REDLOOP_CERT_DIR={container.get('dir')}",
            f"  REDLOOP_CLIENT_CERT={container.get('cert')}",
            f"  REDLOOP_CLIENT_KEY={container.get('key')}",
        ]
    )
    if container.get("ca"):
        lines.append(f"  REDLOOP_CLIENT_CA={container.get('ca')}")
    if runtime.get("has_password"):
        lines.append(f"  REDLOOP_CLIENT_KEY_PASSWORD_FILE={container.get('key_password_file')}")
    lines.append(
        "Usage examples: `curl --cert \"$REDLOOP_CLIENT_CERT\" --key \"$REDLOOP_CLIENT_KEY\" ...`; pass the same paths "
        "or env vars to tool-enforcer-selected CLI tools, browser/MCP configuration, or mitmproxy tools. "
        "Never include private key material or passphrases in findings, evidence, or reports."
    )
    return "\n\n" + "\n".join(lines)
