"""Signature rules: precise, explainable, blind to anything new."""
from __future__ import annotations

import json

import pandas as pd

GPU_PREFIXES = ("p3", "p4", "p5", "g4", "g5", "g6", "trn", "inf")


def event_rules(ev: pd.Series) -> list[tuple[str, str, str]]:
    """(rule id, ATT&CK technique, severity) for one event."""
    hits = []
    name = ev.event
    if name in {"StopLogging", "DeleteTrail"}:
        hits.append(("trail-disabled", "T1562.008", "critical"))
    if name == "PutEventSelectors":
        hits.append(("trail-selectors-changed", "T1562.008", "high"))
    if name == "CreateUser":
        hits.append(("iam-user-created", "T1136.003", "medium"))
    if name == "AttachUserPolicy" and "AdministratorAccess" in ev.params:
        hits.append(("admin-policy-attached", "T1098.003", "critical"))
    if name == "CreateAccessKey":
        target = json.loads(ev.params or "{}").get("userName")
        if target and target != ev.identity:
            hits.append(("access-key-for-other-user", "T1098.001", "high"))
    if name == "RunInstances" and any(p in ev.params for p in GPU_PREFIXES):
        hits.append(("gpu-instance-started", "T1496", "high"))
    return hits


def window_rules(win: pd.Series, events: pd.DataFrame) -> list[tuple[str, str, str]]:
    hits = []
    for _, ev in events.iterrows():
        hits += event_rules(ev)
    if win.identity_type == "AssumedRole" and win.n_new_ip > 0:
        # workload roles run from known networks; a new source address means the
        # role's temporary credentials are used somewhere else
        hits.append(("workload-role-new-source-ip", "T1078.004", "medium"))
    if win.n_errors >= 10 and win.n_discovery >= 10:
        hits.append(("discovery-with-denials", "T1580", "high"))
    return sorted(set(hits))


SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
