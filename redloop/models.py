"""Named model profiles and purpose mappings (including Self-Evolve).

Profiles live in ``<REDLOOP_HOME>/models.json`` so adding a new model never
requires editing the repository config.  A profile can reference an API key
through an environment variable or a protected key file; raw keys supplied via
the CLI/UI are written to ``<REDLOOP_HOME>/keys/`` and only the path is stored.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import uuid
from pathlib import Path
from typing import Any

from .config import Config
from .llm import OpenAICompatProvider
from .util import ensure_dir, iso_ts, read_json

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,48}$")
PROFILE_FIELDS = (
    "provider",
    "model",
    "base_url",
    "api_key_env",
    "api_key_file",
    "temperature",
    "max_tokens",
    "extra_headers",
)
CONFIGURED_ALIASES = {"configured", "same", "current", "default-config", ""}


def models_path(home: Path | str) -> Path:
    return Path(home).expanduser() / "models.json"


def _empty_registry() -> dict[str, Any]:
    return {"profiles": {}, "mappings": {}, "updated_at": ""}


def load_registry(home: Path | str, base_config: Config | None = None) -> dict[str, Any]:
    home = Path(home).expanduser()
    data = _empty_registry()
    path = models_path(home)
    if path.exists():
        try:
            raw = read_json(path)
        except Exception:
            raw = {}
        if isinstance(raw, dict):
            profiles = raw.get("profiles")
            mappings = raw.get("mappings")
            data["profiles"] = dict(profiles) if isinstance(profiles, dict) else {}
            data["mappings"] = dict(mappings) if isinstance(mappings, dict) else {}
            data["updated_at"] = str(raw.get("updated_at") or "")
    # Optional declarative profiles/mappings in redloop.json (models.json wins).
    if base_config is not None:
        raw_cfg = getattr(base_config, "raw", None) or {}
        configured_profiles = raw_cfg.get("model_profiles")
        if isinstance(configured_profiles, dict):
            for name, profile in configured_profiles.items():
                if isinstance(profile, dict):
                    data["profiles"].setdefault(str(name), dict(profile))
        evolve_model = raw_cfg.get("evolve_model")
        if evolve_model and "evolve" not in data["mappings"]:
            data["mappings"]["evolve"] = str(evolve_model)
    return data


def save_registry(home: Path | str, data: dict[str, Any]) -> Path:
    path = models_path(home)
    ensure_dir(path.parent)
    payload = {
        "profiles": dict(data.get("profiles") or {}),
        "mappings": dict(data.get("mappings") or {}),
        "updated_at": iso_ts(),
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def _validate_name(name: str) -> str:
    name = str(name or "").strip()
    if not NAME_RE.match(name):
        raise ValueError(
            "model profile name must start with a letter/number and use only letters, digits, '.', '_' or '-'"
        )
    return name


def _clean_profile(profile: dict[str, Any]) -> dict[str, Any]:
    model = str(profile.get("model") or "").strip()
    base_url = str(profile.get("base_url") or "").strip().rstrip("/")
    if not model:
        raise ValueError("model is required")
    if not base_url:
        raise ValueError("base_url is required")
    out: dict[str, Any] = {
        "provider": str(profile.get("provider") or "openai").strip() or "openai",
        "model": model,
        "base_url": base_url,
    }
    for key in ("api_key_env", "api_key_file"):
        value = profile.get(key)
        if value not in (None, ""):
            out[key] = str(value).strip()
    for key, cast in (("temperature", float), ("max_tokens", int)):
        value = profile.get(key)
        if value not in (None, ""):
            try:
                out[key] = cast(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid {key}: {value!r}") from exc
    headers = profile.get("extra_headers")
    if isinstance(headers, dict) and headers:
        out["extra_headers"] = {str(k): str(v) for k, v in headers.items()}
    return out


def add_profile(
    home: Path | str,
    name: str,
    profile: dict[str, Any],
    *,
    overwrite: bool = True,
    raw_api_key: str = "",
) -> dict[str, Any]:
    home = Path(home).expanduser()
    name = _validate_name(name)
    data = load_registry(home)
    if not overwrite and name in data["profiles"]:
        raise ValueError(f"model profile already exists: {name}")
    cleaned = _clean_profile(profile)
    key = str(raw_api_key or "").strip()
    if key:
        keys_dir = ensure_dir(home / "keys")
        key_path = keys_dir / f"model-{name}.key"
        key_path.write_text(key, encoding="utf-8")
        try:
            key_path.chmod(0o600)
        except OSError:
            pass
        cleaned["api_key_file"] = str(key_path)
    data["profiles"][name] = cleaned
    save_registry(home, data)
    return cleaned


def remove_profile(home: Path | str, name: str) -> bool:
    home = Path(home).expanduser()
    data = load_registry(home)
    existed = name in data["profiles"]
    data["profiles"].pop(name, None)
    for purpose, mapped in list(data["mappings"].items()):
        if mapped == name:
            data["mappings"].pop(purpose, None)
    if existed:
        save_registry(home, data)
    return existed


def map_profile(home: Path | str, purpose: str, name: str) -> dict[str, Any]:
    home = Path(home).expanduser()
    purpose = str(purpose or "evolve").strip() or "evolve"
    data = load_registry(home)
    selected = str(name or "").strip()
    if selected in CONFIGURED_ALIASES:
        data["mappings"].pop(purpose, None)
    else:
        if selected not in data["profiles"]:
            raise ValueError(f"unknown model profile: {selected}")
        data["mappings"][purpose] = selected
    save_registry(home, data)
    return dict(data["mappings"])


def profile_view(profile: dict[str, Any]) -> dict[str, Any]:
    """Return a profile without secret values or raw header values."""
    headers = profile.get("extra_headers") if isinstance(profile.get("extra_headers"), dict) else {}
    return {
        "provider": profile.get("provider") or "openai",
        "model": profile.get("model") or "",
        "base_url": profile.get("base_url") or "",
        "api_key_env": profile.get("api_key_env") or "",
        "api_key_file": profile.get("api_key_file") or "",
        "temperature": profile.get("temperature"),
        "max_tokens": profile.get("max_tokens"),
        "extra_header_names": sorted(headers.keys()),
    }


def registry_view(home: Path | str, base_config: Config | None = None) -> dict[str, Any]:
    data = load_registry(home, base_config)
    configured = None
    if base_config is not None:
        configured = {
            "provider": base_config.provider,
            "model": base_config.model,
            "base_url": base_config.base_url,
            "api_key_env": base_config.api_key_env,
            "api_key_file": base_config.api_key_file,
            "has_key": bool(base_config.api_key),
        }
    mapped = str(data["mappings"].get("evolve") or "")
    return {
        "configured": configured,
        "profiles": [
            {"name": name, **profile_view(profile)}
            for name, profile in sorted(data["profiles"].items())
            if isinstance(profile, dict)
        ],
        "mappings": dict(data["mappings"]),
        "evolve_profile": mapped or "configured",
    }


def resolve_evolve_config(
    base_config: Config,
    home: Path | str | None = None,
    profile: str | None = None,
    overrides: dict[str, Any] | None = None,
    *,
    purpose: str = "evolve",
    workspace: Path | str | None = None,
) -> tuple[Config, dict[str, Any]]:
    """Resolve the model config for Self-Evolve.

    ``profile=None`` uses the ``evolve`` mapping (or the configured model when
    unmapped).  ``profile='configured'`` forces the configured model; any other
    name selects a saved profile.  Non-empty ``overrides`` apply last.
    """
    home = Path(home or base_config.home).expanduser()
    registry = load_registry(home, base_config)
    selected = profile
    if selected in (None, "", "auto"):
        selected = str(registry["mappings"].get(purpose) or "configured")
    selected = str(selected)
    raw = dict(base_config.raw or {})
    configured = selected.strip().lower() in CONFIGURED_ALIASES
    if configured:
        selected_name = "configured"
    else:
        profile_data = registry["profiles"].get(selected)
        if not isinstance(profile_data, dict):
            available = ", ".join(sorted(registry["profiles"])) or "(none)"
            raise ValueError(
                f"unknown model profile {selected!r}; available profiles: {available}; use 'configured' for the configured model"
            )
        # A new profile must not accidentally inherit another provider's key file.
        raw["api_key_env"] = "REDLOOP_API_KEY"
        raw["api_key_file"] = ""
        raw["extra_headers"] = {}
        raw["temperature"] = base_config.temperature
        raw["max_tokens"] = base_config.max_tokens
        raw.update({k: v for k, v in profile_data.items() if k in PROFILE_FIELDS})
        selected_name = selected
    overrides = dict(overrides or {})
    for key in ("provider", "model", "base_url", "api_key_env", "api_key_file"):
        value = overrides.get(key)
        if value not in (None, ""):
            raw[key] = str(value).strip()
    if overrides.get("api_key_file"):
        raw["api_key_file"] = str(overrides["api_key_file"])
    for key, cast in (("temperature", float), ("max_tokens", int)):
        value = overrides.get(key)
        if value not in (None, ""):
            raw[key] = cast(value)
    if isinstance(overrides.get("extra_headers"), dict):
        raw["extra_headers"] = {str(k): str(v) for k, v in overrides["extra_headers"].items()}
    if workspace is not None:
        raw["workspace"] = str(Path(workspace).expanduser())
    resolved_workspace = Path(raw.get("workspace") or base_config.workspace)
    if not resolved_workspace.is_absolute() and not workspace:
        # Preserve relative config workspaces relative to the original cwd.
        raw["workspace"] = str(base_config.workspace)
    cfg = Config.from_dict(raw, home=base_config.home)
    meta = {
        "profile": selected_name,
        "configured_model": configured,
        "provider": cfg.provider,
        "model": cfg.model,
        "base_url": cfg.base_url,
        "has_key": bool(cfg.api_key),
    }
    return cfg, meta


def build_provider(config: Config, timeout: int = 180):
    extra_headers = dict(getattr(config, "raw", {}).get("extra_headers") or {}) if isinstance(getattr(config, "raw", {}), dict) else {}
    extra_headers = {str(k): str(v) for k, v in extra_headers.items()}
    if "opencode.ai/zen/go" in (config.base_url or "") and not any(
        key.lower() == "x-opencode-session" for key in extra_headers
    ):
        extra_headers["x-opencode-session"] = str(uuid.uuid4())
    return OpenAICompatProvider(
        base_url=config.base_url,
        model=config.model,
        api_key=config.api_key,
        temperature=config.temperature,
        max_tokens=config.max_tokens,
        timeout=timeout,
        extra_headers=extra_headers,
    )


def test_profile(
    base_config: Config,
    home: Path | str | None = None,
    profile: str | None = None,
    overrides: dict[str, Any] | None = None,
    prompt: str = "Reply with exactly: OK",
) -> dict[str, Any]:
    try:
        cfg, meta = resolve_evolve_config(base_config, home=home, profile=profile, overrides=overrides)
        provider = build_provider(cfg, timeout=45)
        response = provider.complete([{"role": "user", "content": prompt}], [])
        return {
            "ok": True,
            "profile": meta["profile"],
            "model": response.model or cfg.model,
            "base_url": cfg.base_url,
            "content": (response.content or "")[:120],
        }
    except Exception as exc:  # noqa: BLE001 - diagnostic endpoint
        return {
            "ok": False,
            "profile": str(profile or "configured"),
            "error": f"{type(exc).__name__}: {exc}"[:1200],
        }
