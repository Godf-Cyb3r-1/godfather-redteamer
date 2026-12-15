"""Shell scripts that run in the sandbox for directory transfers and staged stdin.

They are the CLI's (cmd/instabox/transfer.go, guestsh.go, remote_exec.go), as the TypeScript SDK
carries them (src/guest.ts), so ``files.upload``, ``files.download`` and binary stdin take the same
path as ``instabox push``, ``instabox pull`` and ``instabox exec --stdin``, and work on GNU (Linux)
and BSD (macOS) tools alike.
"""

from __future__ import annotations

import secrets
import shlex

#: Prefix of the temporary archive of an upload or download (the CLI's).
TRANSFER_TMP_PREFIX = "/tmp/.instabox-transfer-"
#: Prefix of a staged stdin file (the CLI's).
STDIN_TMP_PREFIX = "/tmp/.instabox-stdin-"
PUSH_MARK = "INSTABOX-PUSH\0"
PULL_MARK = "INSTABOX-PULL\0"

#: Raw bytes per exec of the fallback without the file routes: 1,024,000 in base64, under the
#: API's 1 MiB stdin limit.
EXEC_CHUNK_BYTES = 768_000

# cmd/instabox/guestsh.go guestFns (the functions these scripts use).
_GUEST_FNS = r"""fsize() { local n; n=$(wc -c < "$1") && echo $((n)); }
fmode() { stat -c %a -- "$1" 2>/dev/null || stat -f %Lp -- "$1"; }
b64() { base64 | tr -d '\n'; }
rng() { { dd bs=1 skip="$2" count=0 2>/dev/null; head -c "$3"; } < "$1"; }
rpe() { readlink -e -- "$1" 2>/dev/null || { [ -e "$1" ] && rpm "$1"; }; }
rpm() {
  realpath -m -- "$1" 2>/dev/null && return
  local r; r=$(readlink -f -- "$1" 2>/dev/null) && [ -n "$r" ] && { printf '%s\n' "$r"; return; }
  r=$(CDPATH= cd -P -- "$(dirname -- "$1")" 2>/dev/null && pwd -P) && { printf '%s/%s\n' "${r%/}" "$(basename -- "$1")"; return; }
  case $1 in /*) printf '%s\n' "$1" ;; *) printf '%s\n' "$PWD/$1" ;; esac
}
"""

#: Appends one base64 chunk (stdin) to IB_TMP, creating it 0600 on the first (IB_FIRST=1): the
#: CLI's pushChunkScript, for a server without the file routes.
PUSH_CHUNK_SCRIPT = (
    'if [ "$IB_FIRST" = 1 ]; then (umask 077; set -C; base64 -d > "$IB_TMP"); '
    'else base64 -d >> "$IB_TMP"; fi\n'
)

#: The CLI's pushDestScript + pushFinishScript with IB_INTO=1: unpacks the gzipped tar IB_TMP into
#: IB_DEST itself ("~" and relative paths from HOME), creating it and its parents, then removes
#: IB_TMP and prints the resolved destination.
PUSH_FINISH_SCRIPT = (
    "set -eo pipefail\n"
    "trap 'rm -f -- \"$IB_TMP\"' EXIT\n"
    + _GUEST_FNS
    + r"""d=$IB_DEST
case $d in "~") d=$HOME ;; "~/"*) d=$HOME/${d#"~/"} ;; esac
mkdir -p -- "$d"
tar -xzf "$IB_TMP" -C "$d" --no-same-owner
printf 'INSTABOX-PUSH\0ok\0%s\0' "$(rpm "$d")"
"""
)

# Packs directory $1 into the gzipped tar $2 (as the CLI's pullStartScript does) and prints "dir",
# the resolved path and the archive's size; or "missing", or "not_a_dir" and the path. The
# archive is kept for the caller to fetch.
_PULL_START = (
    _GUEST_FNS
    + r"""set -eo pipefail
printf 'INSTABOX-PULL\0'
r=$(rpe "$1") || { printf 'missing\0'; exit 0; }
[ -d "$r" ] || { printf 'not_a_dir\0%s\0' "$r"; exit 0; }
umask 077
trap '[ "$ok" = 1 ] || rm -f -- "$2"' EXIT
COPYFILE_DISABLE=1 tar -czf "$2" -C "$r" .
printf 'dir\0%s\0%s\0' "$r" "$(fsize "$2")"
ok=1
"""
)

# Prints $4 bytes of $3 from offset $2 in base64 (the CLI's pullChunkScript, without the removal).
_PULL_CHUNK = (
    _GUEST_FNS
    + r"""set -eo pipefail
printf 'INSTABOX-PULL\0'
rng "$3" "$2" "$4" | b64
"""
)

_PULL_REMOVE = 'rm -f -- "$2"'


def _pull_cmd(script: str, *args: str) -> str:
    """The CLI's pullCmd: runs ``script`` as root when sudo allows it (as the file routes read),
    with IB_PATH resolved against HOME first and passed as $1, then ``args``."""
    run = 'bash -c "$S" _ "$p" ' + " ".join(shlex.quote(a) for a in args)
    return (
        f"S={shlex.quote(script)}\n"
        'p=$IB_PATH; case $p in "~") p=$HOME ;; "~/"*) p=$HOME/${p#"~/"} ;; esac; '
        "case $p in /*) ;; *) p=$PWD/$p ;; esac\n"
        f"if sudo -n true 2>/dev/null; then exec sudo -n {run}; else exec {run}; fi"
    )


def pull_start_cmd(tmp: str) -> str:
    return _pull_cmd(_PULL_START, tmp)


def pull_chunk_cmd(tmp: str, off: int, n: int) -> str:
    return _pull_cmd(_PULL_CHUNK, str(off), tmp, str(n))


def pull_remove_cmd(tmp: str) -> str:
    return _pull_cmd(_PULL_REMOVE, tmp)


def stdin_prefix(path: str) -> str:
    """The CLI's ``exec --stdin`` prefix: the command reads the staged file and removes it."""
    q = shlex.quote(path)
    return f"exec <{q} || exit 1\nrm -f -- {q}\n"


def random_hex(nbytes: int = 8) -> str:
    return secrets.token_hex(nbytes)
