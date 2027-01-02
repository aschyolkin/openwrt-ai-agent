from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from ..adapters import UCIAdapter, sha256_file
from ..errors import AgentError
from ..models import MutationPlan


_CONFIG = Path("/etc/config")


def _regular(path: Path) -> bool:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise AgentError("invalid_backup", f"Ожидался обычный файл {path}")
    return True


def _snapshot(source: Path, copy: Path, key: str) -> dict[str, Any]:
    if not _regular(source):
        return {key: "", "sha256": "missing"}
    info = source.stat()
    shutil.copyfile(source, copy)
    copy.chmod(0o600)
    digest = sha256_file(str(copy))
    if digest != sha256_file(str(source)):
        raise AgentError("backup_failed", f"Файл изменился при копировании {source}")
    return {key: copy.name, "sha256": digest, "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "gid": info.st_gid}


def _entries(meta: dict[str, Any]):
    for entry in meta["uci"]:
        package = entry["package"]
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", package):
            raise AgentError("invalid_backup", "Недопустимое имя UCI")
        yield entry, _CONFIG / package, "raw"
    for entry in meta["files"]:
        path = Path(entry["path"])
        if not path.is_absolute() or ".." in path.parts:
            raise AgentError("invalid_backup", "Недопустимый путь файла")
        yield entry, path, "backup"


def _replace(source: Path, destination: Path, entry: dict[str, Any]) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
        path = Path(temporary.name)
    try:
        shutil.copyfile(source, path)
        if sha256_file(str(path)) != entry["sha256"]:
            raise AgentError("invalid_backup", "Контрольная сумма копии не совпадает")
        if "uid" in entry:
            os.chown(path, entry["uid"], entry["gid"])
        path.chmod(entry.get("mode", 0o600))
        os.replace(path, destination)
    finally:
        path.unlink(missing_ok=True)


class BackupStore:
    def __init__(self, root: str, uci: UCIAdapter):
        self.root = Path(root)
        self.uci = uci
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def create(self, action_id: str, tool_name: str, plan: MutationPlan) -> str:
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
        directory = self.root / f"{stamp}_{action_id}"
        directory.mkdir(mode=0o700)
        manifest: dict[str, Any] = {
            "action_id": action_id,
            "tool_name": tool_name,
            "created_at": int(time.time()),
            "state": "applying",
            "files": [],
            "uci": [],
        }
        for package in plan.uci_packages:
            entry = _snapshot(_CONFIG / package, directory / f"{package}.config.bak", "raw")
            entry.update(package=package, export="")
            if entry["raw"]:
                export = directory / f"{package}.export"
                self._write_private(export, self.uci.export(package))
                entry.update(export=export.name, export_sha256=sha256_file(str(export)))
            manifest["uci"].append(entry)
        for index, source in enumerate(plan.backup_files):
            entry = _snapshot(Path(source), directory / f"file-{index}.bak", "backup")
            manifest["files"].append({"path": source, **entry})
        self.write_meta(str(directory), manifest)
        return str(directory)

    @staticmethod
    def _write_private(path: Path, content: str) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

    def read_meta(self, directory: str) -> dict[str, Any]:
        try:
            meta = json.loads((Path(directory) / "meta.json").read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                raise ValueError
            return meta
        except (OSError, ValueError) as exc:
            raise AgentError("invalid_backup", f"Повреждён meta.json в {directory}") from exc

    def write_meta(self, directory: str, meta: dict[str, Any]) -> None:
        target = Path(directory) / "meta.json"
        temporary = Path(directory) / ".meta.json.tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(meta, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)

    def update_state(self, directory: str, state: str, extra: dict[str, Any] | None = None) -> None:
        meta = self.read_meta(directory)
        meta["state"] = state
        meta["updated_at"] = int(time.time())
        if extra:
            meta.update(extra)
        self.write_meta(directory, meta)

    def validate(self, directory: str) -> dict[str, Any]:
        base = Path(directory)
        if base.is_symlink() or base.resolve().parent != self.root.resolve():
            raise AgentError("invalid_backup", "Недопустимый каталог бэкапа")
        meta = self.read_meta(directory)
        try:
            if not all(isinstance(meta[key], list) for key in ("files", "uci")):
                raise ValueError
            for entry, destination, key in _entries(meta):
                _regular(destination)
                if entry["sha256"] == "missing":
                    if entry[key]:
                        raise ValueError
                    continue
                if "mode" in entry and (type(entry["mode"]) is not int or not 0 <= entry["mode"] <= 0o7777):
                    raise ValueError
                if ("uid" in entry or "gid" in entry) and not all(
                    type(entry[k]) is int and 0 <= entry[k] < 2**32 - 1 for k in ("uid", "gid")
                ):
                    raise ValueError
                copies = [(entry[key], entry["sha256"])]
                if key == "raw" and "export_sha256" in entry:
                    copies.append((entry["export"], entry["export_sha256"]))
                for name, digest in copies:
                    path = base / name
                    if path.name != name or not _regular(path) or sha256_file(str(path)) != digest:
                        raise ValueError
        except (KeyError, ValueError, TypeError, OSError) as exc:
            raise AgentError("invalid_backup", "Повреждены данные бэкапа") from exc
        return meta

    def verify(self, directory: str) -> dict[str, bool]:
        checks = {}
        for entry, path, key in _entries(self.read_meta(directory)):
            exists = _regular(path)
            label = entry["package"] if key == "raw" else str(path)
            if entry["sha256"] == "missing":
                checks[f"missing_{label}"] = not exists
                continue
            checks[f"hash_{label}"] = exists and sha256_file(str(path)) == entry["sha256"]
            if "mode" in entry:
                checks[f"mode_{label}"] = exists and stat.S_IMODE(path.stat().st_mode) == entry["mode"]
            if "uid" in entry:
                info = path.stat() if exists else None
                checks[f"owner_{label}"] = info is not None and (info.st_uid, info.st_gid) == (entry["uid"], entry["gid"])
        return checks

    def restore(self, directory: str) -> dict[str, Any]:
        meta = self.validate(directory)
        restored: list[str] = []
        base = Path(directory)
        for entry, destination, key in _entries(meta):
            if entry["sha256"] == "missing":
                destination.unlink(missing_ok=True)
            else:
                # Older backups have no checksum for the export. Only trust the raw copy.
                if key == "raw" and "export_sha256" in entry:
                    self.uci.import_text(entry["package"], (base / entry["export"]).read_text(encoding="utf-8"))
                _replace(base / entry[key], destination, entry)
            restored.append(f"uci:{entry['package']}" if key == "raw" else str(destination))
        checks = self.verify(directory)
        if not all(checks.values()):
            raise AgentError("restore_failed", "Проверка восстановления не прошла", checks)
        return {"restored": restored, "checks": checks}

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for directory in sorted(self.root.iterdir(), reverse=True):
            if not directory.is_dir():
                continue
            try:
                meta = self.read_meta(str(directory))
            except AgentError:
                meta = {"state": "invalid", "action_id": directory.name}
            entries.append({
                "directory": directory.name,
                "action_id": meta.get("action_id"),
                "tool_name": meta.get("tool_name"),
                "state": meta.get("state"),
                "created_at": meta.get("created_at"),
            })
            if len(entries) >= limit:
                break
        return entries

    def cleanup(self, retention_days: int) -> int:
        cutoff = time.time() - max(1, retention_days) * 86400
        removed = 0
        for directory in self.root.iterdir():
            if not directory.is_dir() or directory.stat().st_mtime >= cutoff:
                continue
            try:
                state = str(self.read_meta(str(directory)).get("state") or "")
            except AgentError:
                # A damaged backup may be the only recovery material left; it
                # must be inspected manually instead of silently deleted.
                continue
            if state not in {
                "verified", "rolled_back", "rollback_declined",
                "cancelled", "expired", "stale",
            }:
                continue
            shutil.rmtree(directory)
            removed += 1
        return removed

