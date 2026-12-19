"""Follow a local log by name, including across log rotation."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from time import sleep


@contextmanager
def follow_file(path: Path) -> Iterator[Iterator[str]]:
    """Start at EOF and yield complete new lines until the caller stops."""
    stream = path.open("rb")

    def records() -> Iterator[str]:
        nonlocal stream
        pending = bytearray()
        while True:
            # Decode only complete records, even if a write splits a UTF-8 character.
            chunk = stream.readline()
            pending.extend(chunk)
            if chunk.endswith(b"\n"):
                yield pending.decode("utf-8", errors="replace")
                pending.clear()
                continue

            try:
                current = path.stat()
                if not os.path.samestat(current, os.fstat(stream.fileno())):
                    replacement = path.open("rb")
                    stream.close()
                    stream = replacement
                    pending.clear()
                    continue
                if current.st_size < stream.tell():
                    stream.seek(0)
                    pending.clear()
                    continue
            except FileNotFoundError:
                # A rotated log may be renamed before its replacement exists.
                pass
            sleep(0.2)

    try:
        stream.seek(0, os.SEEK_END)
        yield records()
    finally:
        stream.close()
