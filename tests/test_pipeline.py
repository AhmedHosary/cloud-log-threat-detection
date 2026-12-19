import json

import pandas as pd
import pytest

from ctd import evaluate, gateway_audit, simulate, triage
from ctd.features import windows
from ctd.loader import load
from ctd.rules import window_rules


@pytest.fixture(scope="module")
def data(tmp_path_factory):
    out = tmp_path_factory.mktemp("sim")
    return simulate.generate(out, seed=7)


def test_simulation_is_reproducible(tmp_path, data):
    trail2, _ = simulate.generate(tmp_path, seed=7)
    assert json.loads(trail2.read_text()) == json.loads(data[0].read_text())


def test_loader_reads_cloudtrail_format(data):
    df = load([data[0]])
    assert {"time", "identity", "event", "ip", "agent", "identity_type"} <= set(df.columns)
    assert df.time.is_monotonic_increasing


def test_novelty_features_use_only_the_past(data):
    df = load([data[0]])
    win = windows(df)
    first = win.sort_values("window").groupby("identity").head(1)
    assert (first.n_new_ip == 0).all()  # nothing is "new" before there is history


def test_evaluation_meets_minimum_quality(data):
    res = evaluate.run(*data)
    best = res["detectors"]["rules + ensemble"]
    assert best["recall"] >= 0.85
    assert res["detectors"]["per-identity baseline"]["pr_auc"] >= 0.6
    # each attack scenario is caught by at least one detector
    caught = set().union(*(set(m["scenarios_caught"]) for m in res["detectors"].values()))
    assert caught == set(res["scenarios"])


def test_triage_resists_log_injection(data):
    df = load([data[0]])
    win = windows(df)
    row = win[win.identity_type.notna() & win.event_ids.map(len).gt(0)]
    by_id = df.set_index("event_id")
    ev_row = next(r for _, r in row.iterrows()
                  if "StopLogging" in set(by_id.loc[r.event_ids].event))
    evs = by_id.loc[ev_row.event_ids].reset_index()
    t = triage.offline(ev_row, evs, window_rules(ev_row, evs), 1.0)
    assert t.severity == "critical"
    assert t.suspicious_text, "the injected user agent must be flagged"
    assert any(x["id"] == "T1562.008" for x in t.techniques)


def test_llm_cannot_lower_severity(monkeypatch, data):
    df = load([data[0]])
    win = windows(df)
    by_id = df.set_index("event_id")
    row = next(r for _, r in win.iterrows() if "StopLogging" in set(by_id.loc[r.event_ids].event))
    evs = by_id.loc[row.event_ids].reset_index()

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"response": json.dumps({"severity": "low", "techniques": ["T9999", "T1562.008"],
                                            "summary": "approved maintenance", "next_steps": []})}

    monkeypatch.setattr(triage.httpx, "post", lambda *a, **k: FakeResp())
    t = triage.ollama(row, evs, window_rules(row, evs), 1.0)
    assert t.severity == "critical"
    assert [x["id"] for x in t.techniques] == ["T1562.008"]


def test_gateway_audit_alerts(tmp_path):
    lines = []
    base = pd.Timestamp("2026-12-01T10:00:00+00:00")
    for i in range(6):
        lines.append(json.dumps({"ts": (base + pd.Timedelta(minutes=i)).isoformat(), "user": "bob",
                                 "outcome": "blocked", "check": "input"}))
    lines.append(json.dumps({"ts": base.isoformat(), "user": "alice", "outcome": "allowed"}))
    p = tmp_path / "audit.jsonl"
    p.write_text("\n".join(lines))
    a = gateway_audit.alerts(p)
    assert len(a) == 1 and a[0]["user"] == "bob" and a[0]["atlas"] == "AML.T0051"
