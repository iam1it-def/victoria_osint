"""Raw payload storage.

Evidence integrity (ARCHITECTURE §7) requires that the bytes behind a finding be kept
verbatim and addressable by their SHA-256 for as long as the case exists. Storage is
therefore *content-addressed*: the digest is the identity, so re-fetching an unchanged
page costs nothing, two cases quoting the same document share one object, and a stored
payload can be re-verified against the hash recorded in the ``raw_payloads`` row.

Writes go through a temp file plus ``os.replace`` so a crash mid-write can never leave a
truncated object under a name that claims a digest it does not have.

The ``BlobStore`` protocol exists for the same reason ``GraphStore`` does ([D-3]): the
local profile writes to disk, and the server profile will add an S3 implementation behind
this identical interface without touching a single caller.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote, urlparse

from app.core.config import Settings, get_settings


@dataclass(frozen=True, slots=True)
class BlobRef:
    """Everything the ingest transaction needs to persist a ``RawPayload`` row."""

    sha256: str
    storage_uri: str
    size_bytes: int
    content_type: str = "application/octet-stream"


class BlobStore(Protocol):
    async def put(self, content: bytes, *, content_type: str) -> BlobRef: ...

    async def get(self, storage_uri: str) -> bytes: ...


class BlobNotFoundError(LookupError):
    """Raised when a recorded ``storage_uri`` no longer resolves to an object."""


class BlobAccessError(PermissionError):
    """Raised when a URI would read outside the configured blob root."""


class FilesystemBlobStore:
    """Local-profile store: ``<blob_dir>/ab/cd/<sha256>``.

    The two-level shard keeps directory sizes sane; a single flat directory with a few
    hundred thousand payloads degrades badly on both APFS and ext4.
    """

    def __init__(self, root: Path) -> None:
        self._root = root.expanduser().resolve()

    @property
    def root(self) -> Path:
        return self._root

    async def put(self, content: bytes, *, content_type: str) -> BlobRef:
        digest = hashlib.sha256(content).hexdigest()
        path = self._path_for(digest)
        await asyncio.to_thread(self._write, path, content)
        return BlobRef(
            sha256=digest,
            storage_uri=path.as_uri(),
            size_bytes=len(content),
            content_type=content_type,
        )

    async def get(self, storage_uri: str) -> bytes:
        path = self._resolve(storage_uri)
        try:
            return await asyncio.to_thread(path.read_bytes)
        except FileNotFoundError as exc:
            raise BlobNotFoundError(storage_uri) from exc

    def _path_for(self, digest: str) -> Path:
        return self._root / digest[:2] / digest[2:4] / digest

    def _write(self, path: Path, content: bytes) -> None:
        if path.exists():
            # Content-addressed: identical bytes are already on disk under this name, and
            # rewriting them would only risk making a good object briefly unreadable.
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def _resolve(self, storage_uri: str) -> Path:
        parsed = urlparse(storage_uri)
        if parsed.scheme != "file":
            raise BlobAccessError(f"unsupported blob scheme: {parsed.scheme or '(none)'}")
        if parsed.netloc not in ("", "localhost"):
            raise BlobAccessError(f"remote file URI rejected: {storage_uri}")

        candidate = Path(unquote(parsed.path))
        # Resolve symlinks and ``..`` *before* comparing: a stored URI is data, and data
        # from the database is not trusted to stay inside the blob root by itself.
        resolved = candidate.resolve()
        if resolved != self._root and self._root not in resolved.parents:
            raise BlobAccessError(f"blob URI escapes the store root: {storage_uri}")
        return resolved


def make_blob_store(settings: Settings | None = None) -> BlobStore:
    """Build the store implied by the active profile.

    The server profile will branch here to an S3 store; callers keep depending on the
    ``BlobStore`` protocol only.
    """
    resolved = settings or get_settings()
    return FilesystemBlobStore(resolved.blob_dir)


#: Module-level default, mirroring ``services.graph.default_graph_store`` so the ingest
#: path can take a store by injection instead of constructing one per call.
default_blob_store: BlobStore = make_blob_store()
