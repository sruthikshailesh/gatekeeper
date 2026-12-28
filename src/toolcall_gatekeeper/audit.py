"""An append-only audit log where every entry is signed and chained.

Editing, reordering or removing an entry in the middle breaks the chain.
Cutting entries off the end cannot be seen from the file alone, so copy the
latest hash somewhere else if that matters to you.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

_START = "0" * 64
_CONTEXT = b"gatekeeper-audit-v1:"


def _digest(entry: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class AuditLog:
    """Writes one JSON line per decision. Use one log file per process."""

    def __init__(self, path: str | Path, private_key: bytes | str) -> None:
        self.path = Path(path)
        pem = private_key.encode() if isinstance(private_key, str) else private_key
        self._key = serialization.load_pem_private_key(pem, password=None)
        self._lock = threading.Lock()
        self._seq, self._previous = 0, _START
        if self.path.exists():
            self._seq, self._previous = _check_file(self.path, self._key.public_key())

    def write(self, **fields: Any) -> dict[str, Any]:
        with self._lock:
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
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(line, separators=(",", ":")) + "\n")
            self._seq, self._previous = entry["seq"], digest
            return line


def _check_file(path: Path, public_key: Any) -> tuple[int, str]:
    seq, previous = 0, _START
    with path.open(encoding="utf-8") as file:
        for number, text in enumerate(file, start=1):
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
    pem = public_key.encode() if isinstance(public_key, str) else public_key
    return _check_file(Path(path), serialization.load_pem_public_key(pem))[0]
