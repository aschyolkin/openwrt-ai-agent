from __future__ import annotations

import fcntl
import heapq
import json
import os
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


@contextmanager
def _writer_lock(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path) + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def append_record(path: str, record: dict[str, Any]) -> None:
    encoded = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    with _writer_lock(Path(path)):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "ab") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())


def _records(path: Path) -> Iterator[dict[str, Any]]:
    try:
        handle = path.open(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return
    with handle:
        for line in handle:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict) and isinstance(record.get("ts"), (int, float)):
                yield record


def read_page(path: str, contains: str, offset: int, limit: int) -> dict[str, Any]:
    """Scan the log once, retaining at most offset + limit matches in memory."""
    total = 0
    needle = contains.casefold()

    def matching():
        nonlocal total
        for index, record in enumerate(_records(Path(path))):
            record["time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(record["ts"]))
            if needle and needle not in json.dumps(record, ensure_ascii=False).casefold():
                continue
            total += 1
            yield index, record

    newest = heapq.nlargest(
        offset + limit, matching(), key=lambda item: (item[1]["ts"], -item[0]),
    )
    page = [record for _, record in newest[offset:]]
    next_offset = offset + len(page)
    return {
        "entries": page, "total": total, "offset": offset,
        "next_offset": next_offset if next_offset < total else None,
    }


def cleanup(path: str, cutoff: int, protected_actions: set[str]) -> int:
    """Atomically prune expired records without losing concurrent appends."""
    source = Path(path)
    with _writer_lock(source):
        if not any(
            record["ts"] < cutoff and record.get("action_id") not in protected_actions
            for record in _records(source)
        ):
            return 0
        removed = 0
        descriptor, temporary = tempfile.mkstemp(prefix=".audit-", dir=source.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                with source.open(encoding="utf-8", errors="replace") as input_file:
                    for line in input_file:
                        try:
                            record = json.loads(line)
                        except ValueError:
                            record = None
                        if (
                            isinstance(record, dict)
                            and isinstance(record.get("ts"), (int, float))
                            and record["ts"] < cutoff
                            and record.get("action_id") not in protected_actions
                        ):
                            removed += 1
                            continue
                        # Preserve damaged/unknown records for manual inspection.
                        output.write(line)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, source)
            directory = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return removed
