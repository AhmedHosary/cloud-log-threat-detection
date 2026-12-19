"""Read CloudTrail logs (real or simulated) into a flat table."""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import pandas as pd


def _records(path: Path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt") as f:
        text = f.read()
    text = text.strip()
    if text.startswith("{") and '"Records"' in text[:200]:
        yield from json.loads(text)["Records"]
    else:  # JSON lines
        for line in text.splitlines():
            if line.strip():
                yield json.loads(line)


def identity_of(ev: dict) -> str:
    ui = ev.get("userIdentity", {})
    arn = ui.get("arn", "")
    if ui.get("type") == "AssumedRole" and "/" in arn:
        return arn.split("/")[1]
    if "/" in arn:
        return arn.rsplit("/", 1)[1]
    return ui.get("principalId") or ui.get("type", "unknown")


def load(paths: list[str | Path]) -> pd.DataFrame:
    rows = []
    for p in paths:
        p = Path(p)
        files = sorted(p.rglob("*.json*")) if p.is_dir() else [p]
        for f in files:
            for ev in _records(f):
                rows.append({
                    "time": ev["eventTime"],
                    "identity": identity_of(ev),
                    "identity_type": ev.get("userIdentity", {}).get("type", ""),
                    "source": ev.get("eventSource", ""),
                    "event": ev.get("eventName", ""),
                    "region": ev.get("awsRegion", ""),
                    "ip": ev.get("sourceIPAddress", ""),
                    "agent": ev.get("userAgent", ""),
                    "error": ev.get("errorCode") or "",
                    "read_only": bool(ev.get("readOnly", False)),
                    "event_id": ev.get("eventID", ""),
                    "params": json.dumps(ev.get("requestParameters") or {}, sort_keys=True),
                })
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df["time"], utc=True)
    return df.sort_values("time", kind="stable").reset_index(drop=True)
