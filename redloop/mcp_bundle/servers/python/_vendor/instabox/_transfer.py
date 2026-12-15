"""The local side of ``files.upload`` and ``files.download``: listing a directory the way
``instabox push`` does, packing it into a gzipped tar stream in bounded memory, and unpacking one
safely. The TypeScript SDK's src/local.ts, in Python.

Unpacking does its own checks instead of ``tarfile``'s ``filter="data"``: that filter is missing
from Python 3.9.0-3.9.16, 3.10.0-3.10.11 and 3.11.0-3.11.3 (all supported here), and it refuses
symlinks that point outside the destination (``/etc/hosts``, ``../shared``), which ``instabox pull``
and the TypeScript SDK keep as symlinks. The rules here are the TypeScript SDK's: no absolute
names, no ``..``, nothing written through a symlink.
"""

from __future__ import annotations

import errno
import gzip
import ntpath
import os
import queue
import shutil
import stat
import subprocess
import tarfile
import threading
from collections.abc import Iterable, Iterator
from typing import IO, Any, Dict, List, Optional, Tuple, Union

from ._errors import APIError, InstaboxError

#: Size of the chunks a packed archive is handed over in, and of local file reads.
CHUNK_BYTES = 256 * 1024
# Chunks the packing thread may run ahead of the upload: memory is about this many chunks.
_QUEUE_CHUNKS = 4


def transfer_error(message: str, code: str, *, status: Optional[int] = None) -> APIError:
    return APIError(message, code=code, status=status)


def local_error(err: BaseException, what: str) -> InstaboxError:
    """A local file system error as ``local_not_found`` or ``local_io_error``, with the cause."""
    if isinstance(err, InstaboxError):
        return err
    if isinstance(err, FileNotFoundError):
        e = transfer_error(f"{what}: no such file or directory", "local_not_found")
    else:
        e = transfer_error(f"{what}: {err}", "local_io_error")
    e.__cause__ = err
    return e


# --- listing -----------------------------------------------------------------------------------


def _git(args: List[str]) -> Tuple[bool, bytes]:
    try:
        p = subprocess.run(["git", *args], capture_output=True, check=False)
    except OSError:
        return False, b""
    return p.returncode == 0, p.stdout


def list_local(root: str, *, git: bool = True, all: bool = False) -> List[str]:
    """The entries to upload, slash-separated and relative to ``root``: in a git work tree (with
    ``git``) what ``git ls-files -c`` lists (``-co --exclude-standard`` with ``all``), as
    ``instabox push``; else every file, directory and symlink under ``root``, in sorted order."""
    if git:
        ok, out = _git(["-C", root, "rev-parse", "--is-inside-work-tree"])
        if ok and out.strip() == b"true":
            args = ["-co", "--exclude-standard"] if all else ["-c"]
            ok, out = _git(["-C", root, "ls-files", *args, "-z"])
            if not ok:
                raise transfer_error(f"git ls-files failed in {root}", "local_io_error")
            return [os.fsdecode(n) for n in out.split(b"\0") if n]
    names: List[str] = []

    def walk(rel: str) -> None:
        with os.scandir(os.path.join(root, rel) if rel else root) as it:
            ents = sorted(it, key=lambda e: os.fsencode(e.name))
        for e in ents:
            r = f"{rel}/{e.name}" if rel else e.name
            names.append(r)
            if e.is_dir(follow_symlinks=False):
                walk(r)

    walk("")
    return names


# --- packing -----------------------------------------------------------------------------------


class _Cancelled(Exception):
    pass


class _End:
    pass


class _Pipe:
    """A write-only file that hands what is written to a bounded queue, in CHUNK_BYTES pieces."""

    def __init__(self, q: queue.Queue[Any], cancel: threading.Event) -> None:
        self._q = q
        self._cancel = cancel
        self._buf = bytearray()

    def put(self, item: Any) -> None:
        while True:
            if self._cancel.is_set():
                raise _Cancelled()
            try:
                self._q.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    def write(self, b: Any) -> int:
        self._buf += b
        while len(self._buf) >= CHUNK_BYTES:
            self.put(bytes(self._buf[:CHUNK_BYTES]))
            del self._buf[:CHUNK_BYTES]
        return len(b)

    def flush(self) -> None:
        pass

    def finish(self) -> None:
        if self._buf:
            self.put(bytes(self._buf))
            self._buf = bytearray()


class _Exact:
    """Reads a local file for its tar entry, noticing when it is not the size lstat said."""

    def __init__(self, f: IO[bytes], size: int) -> None:
        self._f = f
        self._left = size
        self.short = False

    def read(self, n: int = -1) -> bytes:
        b = self._f.read(n)
        self._left -= len(b)
        if n and not b and self._left > 0:
            self.short = True
        return b

    def grew(self) -> bool:
        return bool(self._f.read(1))


def _file_changed(path: str) -> APIError:
    return transfer_error(f"{path} changed size while it was read", "file_changed")


class PackStream(Iterator[bytes]):
    """A gzipped tar of ``names`` under ``root``, made by a thread as it is read: regular files,
    directories and symlinks (stored as links, never followed); sockets, FIFOs and devices, and
    what is gone, are skipped. At most a few chunks are held at once. ``files`` counts the regular
    files packed; ``close()`` stops the thread."""

    def __init__(self, root: str, names: List[str]) -> None:
        self.files = 0
        self._root = root
        self._names = names
        self._q: queue.Queue[Any] = queue.Queue(maxsize=_QUEUE_CHUNKS)
        self._cancel = threading.Event()
        self._done = False
        self._thread = threading.Thread(target=self._run, name="instabox-pack", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        pipe = _Pipe(self._q, self._cancel)
        try:
            with gzip.GzipFile(fileobj=pipe, mode="wb", compresslevel=6, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tf:
                    for rel in self._names:
                        self._add(tf, rel)
            pipe.finish()
            pipe.put(_End())
        except _Cancelled:
            return
        except BaseException as e:  # noqa: BLE001 - handed to the reader
            try:
                pipe.put(e)
            except _Cancelled:
                return

    def _add(self, tf: tarfile.TarFile, rel: str) -> None:
        path = os.path.join(self._root, *rel.split("/"))
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return  # listed by git, deleted since
        except OSError as e:
            raise local_error(e, path) from e
        ti = tarfile.TarInfo(rel)
        ti.mode = stat.S_IMODE(st.st_mode)
        ti.mtime = int(st.st_mtime)
        if stat.S_ISREG(st.st_mode):
            ti.type = tarfile.REGTYPE
            ti.size = st.st_size
            try:
                with open(path, "rb", buffering=0) as f:
                    src = _Exact(f, st.st_size)
                    try:
                        tf.addfile(ti, src)
                    except OSError as e:
                        if src.short:
                            raise _file_changed(path) from e
                        raise
                    if src.grew():
                        raise _file_changed(path)
            except InstaboxError:
                raise
            except OSError as e:
                raise local_error(e, path) from e
            self.files += 1
        elif stat.S_ISDIR(st.st_mode):
            ti.type = tarfile.DIRTYPE
            tf.addfile(ti)
        elif stat.S_ISLNK(st.st_mode):
            ti.type = tarfile.SYMTYPE
            ti.linkname = os.readlink(path)
            tf.addfile(ti)

    def __iter__(self) -> PackStream:
        return self

    def __next__(self) -> bytes:
        if self._done:
            raise StopIteration
        item = self._q.get()
        if isinstance(item, _End):
            self._done = True
            raise StopIteration
        if isinstance(item, BaseException):
            self._done = True
            raise item
        b: bytes = item
        return b

    def close(self) -> None:
        self._done = True
        self._cancel.set()
        while True:
            try:
                self._q.get_nowait()
            except queue.Empty:
                break
        self._thread.join(timeout=5)


# --- unpacking ---------------------------------------------------------------------------------


class _IterReader:
    """A readable file over an iterator of byte chunks (for ``tarfile`` stream mode)."""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self._it = iter(chunks)
        self._cur = b""
        self._pos = 0

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            parts = [self._cur[self._pos :], *self._it]
            self._cur, self._pos = b"", 0
            return b"".join(parts)
        out: List[bytes] = []
        want = n
        while want > 0:
            if self._pos >= len(self._cur):
                try:
                    self._cur, self._pos = next(self._it), 0
                except StopIteration:
                    break
                continue
            piece = self._cur[self._pos : self._pos + want]
            self._pos += len(piece)
            want -= len(piece)
            out.append(piece)
        return out[0] if len(out) == 1 else b"".join(out)


def _unsafe(name: str) -> APIError:
    return transfer_error(
        f"unsafe path {name!r} in the archive from the sandbox", "invalid_response"
    )


# Windows device names: a file named so (any extension) opens the device, not a file.
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    f"{d}{i}" for d in ("COM", "LPT") for i in [*range(1, 10), "\u00b9", "\u00b2", "\u00b3"]
}


_WINDOWS = os.name == "nt"


def _components(name: str, windows: bool = _WINDOWS) -> List[str]:
    """An archive name (or a hard link's target) as path components under the root: no absolute
    paths, no ``..``, no backslash or NUL. With ``windows`` (the default on Windows) also no
    drive (``D:x``, checked with ``ntpath``: there ``os.path.join(root, "D:x")`` leaves ``root``
    for drive D), no ``:`` at all, no device names and no trailing dot or space, which Windows
    would rewrite. Elsewhere ``a:b`` is an ordinary name."""
    if name.startswith("/") or (windows and ntpath.splitdrive(name)[0]):
        raise _unsafe(name)
    parts: List[str] = []
    for p in name.split("/"):
        if p in ("", "."):
            continue
        if p == ".." or "\\" in p or "\0" in p:
            raise _unsafe(name)
        if windows and (
            ntpath.splitdrive(p)[0]
            or ":" in p
            or p[-1] in ". "
            or p.split(".")[0].rstrip(" ").upper() in _RESERVED
        ):
            raise _unsafe(name)
        parts.append(p)
    return parts


class _Unpacker:
    def __init__(self, dest: str, windows: bool) -> None:
        self.windows = windows
        os.makedirs(dest, exist_ok=True)
        self.root = os.path.realpath(dest)
        self.dir_modes: List[Tuple[str, int]] = []
        # Existing directories given u+wx for the extraction, with the mode they had.
        self.opened: Dict[str, int] = {}
        self.files = 0

    def _open(self, path: str, st: os.stat_result) -> None:
        """Gives an existing directory owner write and search while entries go into it (one a
        previous download left 0555, say); ``finish`` puts its mode back."""
        mode = stat.S_IMODE(st.st_mode)
        if path not in self.opened and mode & 0o300 != 0o300:
            os.chmod(path, mode | 0o300)
            self.opened[path] = mode

    def ensure_dir(self, parts: List[str], name: str) -> str:
        """The directory of ``parts`` under the root, created where missing; a symlink or a file
        on the way is refused, never followed."""
        cur = self.root
        self._open(cur, os.lstat(cur))
        for p in parts:
            cur = os.path.join(cur, p)
            try:
                st: Optional[os.stat_result] = os.lstat(cur)
            except FileNotFoundError:
                st = None
            if st is None:
                os.mkdir(cur, 0o755)
            elif not stat.S_ISDIR(st.st_mode):
                raise _unsafe(name)
            else:
                self._open(cur, st)
        return cur

    def clear(self, path: str, name: str) -> None:
        """Removes what is at ``path`` (not a directory), so an entry never writes through it."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return
        if stat.S_ISDIR(st.st_mode):
            raise transfer_error(
                f"{name} is a directory locally; the archive has a file there", "local_io_error"
            )
        os.unlink(path)

    def write_file(self, path: str, src: IO[bytes], mode: int) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, mode | 0o200)
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(src, out, CHUNK_BYTES)
        os.chmod(path, mode)

    def entry(self, tf: tarfile.TarFile, ti: tarfile.TarInfo) -> None:
        parts = _components(ti.name, self.windows)
        if not parts:
            return
        parent = self.ensure_dir(parts[:-1], ti.name)
        path = os.path.join(parent, parts[-1])
        if ti.isdir():
            self.ensure_dir(parts, ti.name)
            self.dir_modes.append((path, ti.mode))
        elif ti.isreg():
            self.clear(path, ti.name)
            f = tf.extractfile(ti)
            assert f is not None
            self.write_file(path, f, ti.mode)
            self.files += 1
        elif ti.issym():
            self.clear(path, ti.name)
            os.symlink(ti.linkname, path)
        elif ti.islnk():
            # A hard link to an earlier entry: copied (its target is checked like any entry).
            tparts = _components(ti.linkname, self.windows)
            if not tparts:
                raise _unsafe(ti.linkname)
            target = os.path.join(self.ensure_dir(tparts[:-1], ti.linkname), tparts[-1])
            try:
                tst = os.lstat(target)
            except FileNotFoundError:
                raise _unsafe(ti.linkname) from None
            if not stat.S_ISREG(tst.st_mode):
                raise _unsafe(ti.linkname)
            self.clear(path, ti.name)
            with open(target, "rb") as src:
                self.write_file(path, src, stat.S_IMODE(tst.st_mode))
            self.files += 1
        # Devices and FIFOs are skipped.

    def finish(self) -> None:
        """Directory modes last, deepest first, so a read-only directory does not stop its
        entries: the archive's for the directories it names, and for the others opened for the
        extraction the mode they had. Also run when the extraction failed part way."""
        for path, mode in reversed(self.dir_modes):
            os.chmod(path, mode)
            self.opened.pop(path, None)
        for path in sorted(self.opened, key=len, reverse=True):
            os.chmod(path, self.opened[path])
        self.opened.clear()


def unpack_local(chunks: Iterable[bytes], dest: str, *, windows: bool = _WINDOWS) -> int:
    """Unpacks a gzipped tar stream into ``dest`` (created with its parents) as it arrives. No
    entry can write outside ``dest``: names with ``..`` or a leading ``/`` are refused, and a path
    whose directory is a symlink is refused rather than followed; a file or symlink entry replaces
    a symlink at its path instead of writing through it. Existing files are replaced, others kept.
    Returns the number of regular files written. ``windows`` applies Windows' naming rules
    (``_components``); it defaults to whether this is Windows."""
    u = _Unpacker(dest, windows)
    try:
        try:
            with tarfile.open(fileobj=_IterReader(chunks), mode="r|gz") as tf:  # type: ignore[call-overload]
                for ti in tf:
                    u.entry(tf, ti)
        finally:
            u.finish()
    except (tarfile.TarError, EOFError, gzip.BadGzipFile) as e:
        raise transfer_error(
            f"the archive from the sandbox is not a valid gzipped tar: {e}", "invalid_response"
        ) from e
    except OSError as e:
        if e.errno in (errno.EEXIST, errno.ELOOP):
            raise _unsafe(str(e.filename)) from e
        raise
    return u.files


# --- sources of files.write --------------------------------------------------------------------

WriteData = Union[str, bytes, bytearray, memoryview, IO[bytes], IO[str], Iterable[Any]]


def as_bytes(data: Any) -> Optional[bytes]:
    """``data`` as bytes when it is not a stream."""
    if isinstance(data, str):
        return data.encode()
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    return None


def chunk_bytes(chunk: Any) -> bytes:
    if isinstance(chunk, (bytes, bytearray, memoryview)):
        return bytes(chunk)
    if isinstance(chunk, str):
        return chunk.encode()
    raise TypeError(
        "a stream given to files.write yielded something other than bytes or str: "
        + type(chunk).__name__
    )


def as_iterator(data: Any) -> Iterator[Any]:
    """A stream (a file object, or an iterable of bytes or str chunks) as an iterator of chunks."""
    read = getattr(data, "read", None)
    if callable(read):

        def chunks() -> Iterator[Any]:
            while True:
                c = read(CHUNK_BYTES)
                if not c:
                    return
                yield c

        return chunks()
    if hasattr(data, "__aiter__"):
        raise TypeError(
            "files.write takes a synchronous stream; this client has no async API, "
            "so read an async iterable into a file or a generator first"
        )
    try:
        return iter(data)
    except TypeError:
        raise TypeError(
            "files.write takes str, bytes, a binary file object or an iterable of bytes, not "
            + type(data).__name__
        ) from None


def rechunk(src: Iterable[bytes], size: int) -> Iterator[bytes]:
    """Re-cuts a stream into chunks of exactly ``size`` bytes (the last one shorter)."""
    buf = bytearray()
    for c in src:
        buf += c
        while len(buf) >= size:
            yield bytes(buf[:size])
            del buf[:size]
    if buf:
        yield bytes(buf)
