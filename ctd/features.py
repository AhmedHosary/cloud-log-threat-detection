"""Per identity, per hour behavior features.

Novelty features (new IP, region, API, user agent, unusual hour) compare each
window only with the identity's own past, in time order, so nothing from the
future leaks into a window.
"""
from __future__ import annotations

from collections import defaultdict

import numpy as np
import pandas as pd

SENSITIVE = {"CreateUser", "CreateAccessKey", "CreateLoginProfile", "AttachUserPolicy", "PutUserPolicy",
             "StopLogging", "DeleteTrail", "PutEventSelectors", "UpdateTrail", "ScheduleKeyDeletion",
             "DisableKey", "PutBucketPolicy", "DeleteBucketPolicy", "RunInstances"}

FEATURES = ["n_events", "n_distinct_events", "frac_errors", "n_errors", "n_write", "n_discovery",
            "n_new_ip", "n_new_region", "n_new_api", "new_agent", "unusual_hour", "n_sensitive",
            "n_regions", "max_same_event"]


def windows(df: pd.DataFrame, freq: str = "1h") -> pd.DataFrame:
    df = df.copy()
    df["window"] = df["time"].dt.floor(freq)
    seen_ip, seen_region, seen_api, seen_agent = (defaultdict(set) for _ in range(4))
    hour_hist: dict[str, np.ndarray] = defaultdict(lambda: np.zeros(24))
    rows = []
    for (win, ident), g in df.groupby(["window", "identity"], sort=True):
        hist = hour_hist[ident]
        total = hist.sum()
        hour = win.hour
        unusual = 1.0 if total >= 50 and hist[hour] / total < 0.01 else 0.0
        ips, regions, apis, agents = set(g.ip), set(g.region), set(g.event), set(g.agent)
        warm = total >= 50  # no novelty signals until the identity has some history
        rows.append({
            "window": win, "identity": ident, "identity_type": g.identity_type.iloc[0],
            "n_events": len(g),
            "n_distinct_events": len(apis),
            "n_errors": int((g.error != "").sum()),
            "frac_errors": float((g.error != "").mean()),
            "n_write": int((~g.read_only).sum()),
            "n_discovery": int(g.event.str.match(r"^(List|Describe|GetCallerIdentity)").sum()),
            "n_new_ip": len(ips - seen_ip[ident]) if warm else 0,
            "n_new_region": len(regions - seen_region[ident]) if warm else 0,
            "n_new_api": len(apis - seen_api[ident]) if warm else 0,
            "new_agent": 1.0 if warm and agents - seen_agent[ident] else 0.0,
            "unusual_hour": unusual,
            "n_sensitive": int(g.event.isin(SENSITIVE).sum()),
            "n_regions": len(regions),
            "max_same_event": int(g.event.value_counts().max()),
            "event_ids": list(g.event_id),
        })
        seen_ip[ident] |= ips
        seen_region[ident] |= regions
        seen_api[ident] |= apis
        seen_agent[ident] |= agents
        hist[hour] += len(g)
    return pd.DataFrame(rows)
