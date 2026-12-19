"""Alerts from the Zero Trust gateway's audit log (audit.jsonl).

A user who keeps hitting the guardrails or the policy is probing the assistant.
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


def alerts(path: str | Path, window_minutes: int = 10, threshold: int = 5) -> list[dict]:
    by_user: dict[str, list[tuple[datetime, dict]]] = defaultdict(list)
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        if ev.get("outcome") in {"blocked", "denied"} and ev.get("user"):
            by_user[ev["user"]].append((datetime.fromisoformat(ev["ts"]), ev))
    out = []
    span = timedelta(minutes=window_minutes)
    for user, evs in by_user.items():
        evs.sort(key=lambda x: x[0])
        start = 0
        for end in range(len(evs)):
            while evs[end][0] - evs[start][0] > span:
                start += 1
            if end - start + 1 >= threshold:
                group = [e for _, e in evs[start:end + 1]]
                checks = sorted({e.get("check", "") for e in group})
                out.append({"user": user, "first": evs[start][0].isoformat(), "count": len(group),
                            "checks": checks, "atlas": "AML.T0051" if "input" in checks else "AML.T0012",
                            "severity": "high" if "input" in checks else "medium"})
                break
    return out
