"""Configuration loading for instabox-pool-mcp.

Accounts can be supplied in three ways (in order of precedence):

1. ``INSTABOX_ACCOUNTS_FILE`` points at a JSON file.
2. ``INSTABOX_API_KEYS`` contains an inline list of keys.
3. ``~/.config/instabox-pool-mcp/accounts.json`` is loaded if it exists.
4. ``INSTABOX_API_KEY`` is used as a single account named ``default``.

The JSON file may be either a list of account objects or an object with an
``accounts`` list.  Inline keys may be a comma/semicolon/newline separated list
(``free-1=ibk_...,free-2=ibk_...``), a JSON list, or a JSON object mapping
aliases to keys.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

DEFAULT_BASE_URL = "https://api.instabox.sh"
DEFAULT_CONFIG_PATH = Path("~/.config/instabox-pool-mcp/accounts.json").expanduser()

_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_KEY_RE = re.compile(r"^\S+$")


class ConfigError(ValueError):
    """Raised when the pool configuration cannot be loaded or validated."""


@dataclass(frozen=True)
class AccountConfig:
    alias: str
    api_key: str
    label: str = ""
    base_url: str = DEFAULT_BASE_URL
    # Client-side free-tier guard.  ``None`` means "no client-side limit".
    capacity: Optional[int] = 1
    max_concurrency: int = 6


@dataclass(frozen=True)
class PoolSettings:
    accounts: Tuple[AccountConfig, ...]
    create_timeout: float = 600.0
    lifecycle_timeout: float = 600.0
    exec_timeout: float = 60.0
    max_parallel: int = 8
    source: str = "none"

    def account(self, alias: str) -> Optional[AccountConfig]:
        for account in self.accounts:
            if account.alias == alias:
                return account
        return None


def mask_key(key: str) -> str:
    """Return a key safe to log or show to an agent."""
    key = key.strip()
    if not key:
        return ""
    if len(key) <= 12:
        return key[:3] + "..." + key[-2:]
    return key[:8] + "..." + key[-4:]


def _as_int(value: Any, name: str, minimum: int = 0, maximum: Optional[int] = None) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"{name} must be an integer")
    if isinstance(value, str):
        try:
            value = int(value.strip(), 10)
        except ValueError:
            raise ConfigError(f"{name} must be an integer") from None
    if not isinstance(value, int):
        raise ConfigError(f"{name} must be an integer")
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must be <= {maximum}")
    return value


def _as_float(value: Any, name: str, minimum: float = 1.0) -> float:
    if isinstance(value, bool):
        raise ConfigError(f"{name} must be a number")
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            raise ConfigError(f"{name} must be a number") from None
    if not isinstance(value, (int, float)):
        raise ConfigError(f"{name} must be a number")
    result = float(value)
    if result < minimum:
        raise ConfigError(f"{name} must be >= {minimum:g}")
    return result


def _as_alias(value: Any, name: str = "alias") -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    alias = value.strip()
    if not _ALIAS_RE.match(alias):
        raise ConfigError(
            f"{name} {value!r} is invalid: use 1-32 letters, digits, '_' or '-', "
            "starting with a letter or digit"
        )
    return alias


def _as_key(value: Any, name: str = "api_key") -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    key = value.strip()
    if not key:
        raise ConfigError(f"{name} must not be empty")
    if not _KEY_RE.match(key):
        raise ConfigError(f"{name} must not contain whitespace")
    return key


def _as_capacity(value: Any, name: str = "capacity") -> Optional[int]:
    if value is None:
        return None
    return _as_int(value, name, minimum=0, maximum=10000)


def _account_from_mapping(
    item: Mapping[str, Any],
    *,
    defaults: Mapping[str, Any],
    default_base_url: str,
    index: int,
) -> AccountConfig:
    if not isinstance(item, Mapping):
        raise ConfigError(f"accounts[{index}] must be an object")
    raw_alias = item.get("alias", item.get("name", item.get("id")))
    if raw_alias is None:
        raw_alias = f"account-{index + 1}"
    alias = _as_alias(raw_alias, f"accounts[{index}].alias")
    key = item.get("api_key", item.get("key", item.get("token")))
    if key is None:
        raise ConfigError(f"accounts[{index}] is missing 'api_key'")
    api_key = _as_key(key, f"accounts[{index}].api_key")

    label = item.get("label", item.get("description", ""))
    if label is None:
        label = ""
    if not isinstance(label, str):
        raise ConfigError(f"accounts[{index}].label must be a string")

    base_url = item.get("base_url", default_base_url)
    if not isinstance(base_url, str) or not base_url.strip():
        raise ConfigError(f"accounts[{index}].base_url must be a non-empty string")

    capacity = item.get("capacity", defaults.get("capacity", 1))
    max_concurrency = item.get(
        "max_concurrency", defaults.get("max_concurrency", 6)
    )

    return AccountConfig(
        alias=alias,
        api_key=api_key,
        label=label.strip(),
        base_url=base_url.strip().rstrip("/"),
        capacity=_as_capacity(capacity, f"accounts[{index}].capacity"),
        max_concurrency=_as_int(
            max_concurrency,
            f"accounts[{index}].max_concurrency",
            minimum=1,
            maximum=64,
        ),
    )


def _dedupe_aliases(accounts: Sequence[AccountConfig]) -> List[AccountConfig]:
    seen: Dict[str, int] = {}
    result: List[AccountConfig] = []
    for account in accounts:
        if account.alias in seen:
            raise ConfigError(
                f"duplicate account alias {account.alias!r}; every account needs a unique alias"
            )
        seen[account.alias] = 1
        result.append(account)
    return result


def _parse_inline_keys(
    value: str,
    *,
    default_base_url: str,
    defaults: Mapping[str, Any],
) -> List[AccountConfig]:
    text = value.strip()
    if not text:
        raise ConfigError("INSTABOX_API_KEYS is empty")

    if text.startswith("[") or text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"INSTABOX_API_KEYS is not valid JSON: {exc}") from exc
        return _accounts_from_json(
            parsed,
            default_base_url=default_base_url,
            defaults=defaults,
            source="INSTABOX_API_KEYS",
        )

    parts = [part.strip() for part in re.split(r"[,;\n]+", text) if part.strip()]
    if not parts:
        raise ConfigError("INSTABOX_API_KEYS contains no keys")

    raw_items: List[Tuple[Optional[str], str]] = []
    for part in parts:
        if "=" in part:
            alias, key = part.split("=", 1)
            raw_items.append((alias.strip(), key.strip()))
        else:
            raw_items.append((None, part))

    explicit = {
        _as_alias(alias, "INSTABOX_API_KEYS alias")
        for alias, _ in raw_items
        if alias
    }
    used = set(explicit)
    accounts: List[AccountConfig] = []
    auto_index = 0
    for alias, key in raw_items:
        if alias:
            account_alias = _as_alias(alias, "INSTABOX_API_KEYS alias")
        else:
            while True:
                auto_index += 1
                candidate = f"account-{auto_index}"
                if candidate not in used:
                    account_alias = candidate
                    used.add(candidate)
                    break
        accounts.append(
            AccountConfig(
                alias=account_alias,
                api_key=_as_key(key),
                label="",
                base_url=default_base_url,
                capacity=_as_capacity(defaults.get("capacity", 1)),
                max_concurrency=_as_int(
                    defaults.get("max_concurrency", 6),
                    "defaults.max_concurrency",
                    minimum=1,
                    maximum=64,
                ),
            )
        )
    return _dedupe_aliases(accounts)


def _accounts_from_json(
    parsed: Any,
    *,
    default_base_url: str,
    defaults: Mapping[str, Any],
    source: str,
) -> List[AccountConfig]:
    items: Any
    if isinstance(parsed, list):
        items = parsed
    elif isinstance(parsed, Mapping):
        if "accounts" in parsed:
            items = parsed["accounts"]
            # A per-file base_url/defaults already handled by caller, but accept
            # them here too for inline JSON objects.
            if isinstance(parsed.get("base_url"), str):
                default_base_url = parsed["base_url"].strip().rstrip("/")
            file_defaults = parsed.get("defaults")
            if isinstance(file_defaults, Mapping):
                merged = dict(defaults)
                merged.update(file_defaults)
                defaults = merged
        else:
            # A plain {alias: key} object.
            items = [{"alias": alias, "api_key": key} for alias, key in parsed.items()]
    else:
        raise ConfigError(f"{source} must contain a JSON list or object")

    if not isinstance(items, list) or not items:
        raise ConfigError(f"{source} contains no accounts")

    accounts: List[AccountConfig] = []
    for index, item in enumerate(items):
        if isinstance(item, str):
            key = _as_key(item, f"{source}[{index}]")
            alias = f"account-{index + 1}"
            accounts.append(
                AccountConfig(
                    alias=alias,
                    api_key=key,
                    base_url=default_base_url,
                    capacity=_as_capacity(defaults.get("capacity", 1)),
                    max_concurrency=_as_int(
                        defaults.get("max_concurrency", 6),
                        "defaults.max_concurrency",
                        minimum=1,
                        maximum=64,
                    ),
                )
            )
        elif isinstance(item, Mapping):
            accounts.append(
                _account_from_mapping(
                    item,
                    defaults=defaults,
                    default_base_url=default_base_url,
                    index=index,
                )
            )
        else:
            raise ConfigError(f"{source}[{index}] must be a string or object")
    return _dedupe_aliases(accounts)


def _load_file(
    path: Path,
    *,
    default_base_url: str,
) -> Tuple[List[AccountConfig], Dict[str, Any]]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read accounts file {path}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"accounts file {path} is not valid JSON: {exc}") from exc

    if isinstance(parsed, list):
        defaults: Mapping[str, Any] = {}
        accounts = _accounts_from_json(
            parsed,
            default_base_url=default_base_url,
            defaults=defaults,
            source=str(path),
        )
        return accounts, {"defaults": defaults}

    if not isinstance(parsed, Mapping):
        raise ConfigError(f"accounts file {path} must contain a JSON list or object")

    base_url = parsed.get("base_url", default_base_url)
    if not isinstance(base_url, str) or not base_url.strip():
        raise ConfigError(f"{path}: base_url must be a non-empty string")
    default_base_url = base_url.strip().rstrip("/")

    defaults = parsed.get("defaults")
    if defaults is None:
        defaults = {}
    elif not isinstance(defaults, Mapping):
        raise ConfigError(f"{path}: defaults must be an object")

    settings: Dict[str, Any] = {
        "defaults": defaults,
        "create_timeout": parsed.get("create_timeout_seconds"),
        "lifecycle_timeout": parsed.get("lifecycle_timeout_seconds"),
        "exec_timeout": parsed.get("exec_timeout_seconds"),
        "max_parallel": parsed.get("max_parallel"),
    }
    accounts = _accounts_from_json(
        parsed,
        default_base_url=default_base_url,
        defaults=defaults,
        source=str(path),
    )
    return accounts, settings


def load_config(
    env: Optional[Mapping[str, str]] = None,
    *,
    config_path: Optional[Path] = None,
) -> PoolSettings:
    """Load and validate the account pool from environment + files."""
    env = env if env is not None else os.environ
    default_base_url = env.get("INSTABOX_API_URL", DEFAULT_BASE_URL).strip().rstrip("/")
    if not default_base_url:
        raise ConfigError("INSTABOX_API_URL must not be empty")

    explicit_file = env.get("INSTABOX_ACCOUNTS_FILE")
    inline_keys = env.get("INSTABOX_API_KEYS")
    single_key = env.get("INSTABOX_API_KEY")
    if inline_keys is not None and not inline_keys.strip():
        inline_keys = None
    if single_key is not None and not single_key.strip():
        single_key = None

    if explicit_file and inline_keys:
        raise ConfigError(
            "set only one of INSTABOX_ACCOUNTS_FILE and INSTABOX_API_KEYS"
        )

    loaded_defaults: Mapping[str, Any] = {}
    file_settings: Dict[str, Any] = {}
    source = "none"

    if explicit_file:
        path = Path(explicit_file).expanduser()
        accounts, file_settings = _load_file(path, default_base_url=default_base_url)
        source = str(path)
    elif inline_keys:
        accounts = _parse_inline_keys(
            inline_keys,
            default_base_url=default_base_url,
            defaults={},
        )
        source = "INSTABOX_API_KEYS"
    else:
        path = config_path or DEFAULT_CONFIG_PATH
        if path.exists():
            accounts, file_settings = _load_file(path, default_base_url=default_base_url)
            source = str(path)
        elif single_key:
            accounts = [
                AccountConfig(
                    alias="default",
                    api_key=_as_key(single_key, "INSTABOX_API_KEY"),
                    base_url=default_base_url,
                )
            ]
            source = "INSTABOX_API_KEY"
        else:
            accounts = []
            source = "none"

    def pick(env_name: str, file_value: Any, default: Any, converter) -> Any:
        if env_name in env and env[env_name] != "":
            return converter(env[env_name], env_name)
        if file_value is not None:
            return converter(file_value, env_name)
        return default

    create_timeout = pick(
        "INSTABOX_MCP_CREATE_TIMEOUT",
        file_settings.get("create_timeout"),
        600.0,
        lambda v, n: _as_float(v, n, minimum=1.0),
    )
    lifecycle_timeout = pick(
        "INSTABOX_MCP_LIFECYCLE_TIMEOUT",
        file_settings.get("lifecycle_timeout"),
        600.0,
        lambda v, n: _as_float(v, n, minimum=1.0),
    )
    exec_timeout = pick(
        "INSTABOX_MCP_EXEC_TIMEOUT",
        file_settings.get("exec_timeout"),
        60.0,
        lambda v, n: _as_float(v, n, minimum=1.0),
    )
    max_parallel = pick(
        "INSTABOX_MCP_MAX_PARALLEL",
        file_settings.get("max_parallel"),
        8,
        lambda v, n: _as_int(v, n, minimum=1, maximum=64),
    )

    return PoolSettings(
        accounts=tuple(accounts),
        create_timeout=create_timeout,
        lifecycle_timeout=lifecycle_timeout,
        exec_timeout=exec_timeout,
        max_parallel=max_parallel,
        source=source,
    )


def settings_summary(settings: PoolSettings) -> Dict[str, Any]:
    """Non-secret view of the configuration, for --check and pool_status."""
    accounts = []
    for account in settings.accounts:
        accounts.append(
            {
                "alias": account.alias,
                "label": account.label,
                "key": mask_key(account.api_key),
                "base_url": account.base_url,
                "capacity": account.capacity,
                "max_concurrency": account.max_concurrency,
            }
        )
    return {
        "source": settings.source,
        "create_timeout_seconds": settings.create_timeout,
        "lifecycle_timeout_seconds": settings.lifecycle_timeout,
        "exec_timeout_seconds": settings.exec_timeout,
        "max_parallel": settings.max_parallel,
        "account_count": len(accounts),
        "accounts": accounts,
    }
