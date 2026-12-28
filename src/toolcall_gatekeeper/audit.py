"""An append-only audit log where every entry is signed and chained.

Editing, reordering or removing an entry in the middle breaks the chain.
Cutting entries off the end cannot be seen from the file alone, so copy the
latest hash somewhere else if that matters to you.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from .tokens import load_private_key, load_public_key

if sys.platform == "win32":
    import msvcrt

    def _lock_file(file: IO[bytes], lock: bool) -> None:
        file.seek(0)
        msvcrt.locking(file.fileno(), msvcrt.LK_LOCK if lock else msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _lock_file(file: IO[bytes], lock: bool) -> None:
        fcntl.flock(file, fcntl.LOCK_EX if lock else fcntl.LOCK_UN)


_START = "0" * 64
_CONTEXT = b"gatekeeper-audit-v1:"


def _digest(entry: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    """Keep other processes on this machine from writing at the same time."""
    with path.open("a+b") as file:
        _lock_file(file, True)
        try:
            yield
        finally:
            _lock_file(file, False)


class AuditLog:
    """Writes one JSON line per decision. Several processes can share a log."""

    def __init__(self, path: str | Path, private_key: bytes | str) -> None:
        self.path = Path(path)
        self._key = load_private_key(private_key)
        self._lock = threading.Lock()
        self._seq, self._previous, self._size = 0, _START, 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._locked():
            self._catch_up()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with self._lock, _file_lock(self.path.with_name(self.path.name + ".lock")):
            yield

    def _catch_up(self) -> None:
        """Read the log again if another process has written to it."""
        size = self.path.stat().st_size if self.path.exists() else 0
        if size != self._size:
            if size < self._size:
                raise ValueError(f"{self.path} got shorter, so entries were removed")
            self._seq, self._previous = _check_file(
                self.path, self._key.public_key(), self._seq, self._previous, self._size
            )
            self._size = size

    def write(self, **fields: Any) -> dict[str, Any]:
        with self._locked():
            self._catch_up()
            entry = {
                "seq": self._seq + 1,
                "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                **fields,
                "previous": self._previous,
            }
            digest = _digest(entry)
            signature = self._key.sign(
                _CONTEXT + digest.encode(), padding.PKCS1v15(), hashes.SHA256()
            )
            line = {**entry, "hash": digest, "signature": base64.b64encode(signature).decode()}
            with self.path.open("ab") as file:
                file.write(json.dumps(line, separators=(",", ":")).encode() + b"\n")
                file.flush()
                self._size = os.fstat(file.fileno()).st_size
            self._seq, self._previous = entry["seq"], digest
            return line


def _check_file(
    path: Path, public_key: Any, seq: int = 0, previous: str = _START, offset: int = 0
) -> tuple[int, str]:
    """Check every entry after `offset`, where `seq` and `previous` were the last ones."""
    if not path.exists():
        raise ValueError(f"{path} is missing")
    with path.open("rb") as file:
        file.seek(offset)
        for number, text in enumerate(file, start=seq + 1):
            try:
                line = json.loads(text)
                signature = base64.b64decode(line.pop("signature"), validate=True)
                digest = line.pop("hash")
                if line["seq"] != seq + 1 or line["previous"] != previous:
                    raise ValueError("entry is missing or out of order")
                if _digest(line) != digest:
                    raise ValueError("entry was changed")
                public_key.verify(
                    signature, _CONTEXT + digest.encode(), padding.PKCS1v15(), hashes.SHA256()
                )
            except InvalidSignature:
                raise ValueError(f"Line {number}: signature is not valid") from None
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                raise ValueError(f"Line {number}: {error}") from error
            seq, previous = line["seq"], digest
    return seq, previous


def verify_audit_log(path: str | Path, public_key: bytes | str) -> int:
    """Return how many entries are intact, or raise ValueError at the first bad one."""
    return _check_file(Path(path), load_public_key(public_key))[0]
