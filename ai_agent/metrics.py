from __future__ import annotations

import time
from pathlib import Path
from typing import Any


def read_proc_stat_cpu_lines() -> dict[str, list[int]]:
    result: dict[str, list[int]] = {}
    with open("/proc/stat", "r", encoding="utf-8") as handle:
        for line in handle:
            if not line.startswith("cpu"):
                break
            parts = line.split()
            name = parts[0]
            if name == "cpu" and len(parts) == 1:
                continue
            result[name] = [int(field) for field in parts[1:]]
    return result


def cpu_usage_percent(sample_seconds: float = 0.2) -> dict[str, float]:
    """Two /proc/stat samples over a short window give an instantaneous
    per-core utilization snapshot (jiffies deltas), same technique 'top' uses."""
    before = read_proc_stat_cpu_lines()
    time.sleep(sample_seconds)
    after = read_proc_stat_cpu_lines()
    usage: dict[str, float] = {}
    for name, after_fields in after.items():
        before_fields = before.get(name)
        if not before_fields or len(before_fields) < 4:
            continue
        total_before = sum(before_fields)
        total_after = sum(after_fields)
        idle_before = before_fields[3] + (before_fields[4] if len(before_fields) > 4 else 0)
        idle_after = after_fields[3] + (after_fields[4] if len(after_fields) > 4 else 0)
        total_delta = total_after - total_before
        idle_delta = idle_after - idle_before
        usage[name] = round(max(0.0, min(100.0, (1 - idle_delta / total_delta) * 100)), 1) if total_delta > 0 else 0.0
    return usage


def cpu_temperatures() -> list[dict[str, Any]]:
    zones: list[dict[str, Any]] = []
    root = Path("/sys/class/thermal")
    if not root.is_dir():
        return zones
    for zone_dir in sorted(root.glob("thermal_zone*")):
        try:
            zone_type = (zone_dir / "type").read_text(encoding="utf-8").strip()
            raw_temp = (zone_dir / "temp").read_text(encoding="utf-8").strip()
            zones.append({"zone": zone_type, "celsius": round(int(raw_temp) / 1000, 1)})
        except (OSError, ValueError):
            continue
    return zones
