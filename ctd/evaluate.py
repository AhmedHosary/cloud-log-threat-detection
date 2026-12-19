"""Train on normal weeks, test on the week with attacks, compare detectors."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from .features import windows
from .loader import load
from .models import Ensemble, IdentityBaseline, IForest
from .rules import window_rules


@dataclass
class Split:
    events: pd.DataFrame
    train: pd.DataFrame
    test: pd.DataFrame
    labels: dict


def prepare(trail: str | Path, labels_path: str | Path) -> Split:
    labels = json.loads(Path(labels_path).read_text())
    events = load([trail])
    win = windows(events)
    attack_of = {}
    for a in labels["attacks"]:
        for eid in a["event_ids"]:
            attack_of[eid] = a["scenario"]
    win["scenario"] = win["event_ids"].map(lambda ids: next((attack_of[i] for i in ids if i in attack_of), ""))
    win["label"] = (win["scenario"] != "").astype(int)
    cutoff = pd.Timestamp(labels["start"]) + pd.Timedelta(days=labels["train_days"])
    train = win[(win.window < cutoff) & (win.label == 0)].reset_index(drop=True)
    test = win[win.window >= cutoff].reset_index(drop=True)
    return Split(events, train, test, labels)


def rule_hits(split: Split, df: pd.DataFrame) -> list[list[tuple[str, str, str]]]:
    by_id = split.events.set_index("event_id")
    return [window_rules(row, by_id.loc[row.event_ids].reset_index()) for _, row in df.iterrows()]


def _metrics(y: np.ndarray, flag: np.ndarray, test: pd.DataFrame, score: np.ndarray | None) -> dict:
    tp = int((flag & (y == 1)).sum())
    fp = int((flag & (y == 0)).sum())
    fn = int((~flag & (y == 1)).sum())
    days = max(1, test.window.dt.date.nunique())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    caught = sorted(set(test.scenario[flag & (y == 1)]))
    return {"precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
            "pr_auc": round(float(average_precision_score(y, score)), 3) if score is not None else None,
            "false_alerts_per_day": round(fp / days, 2), "scenarios_caught": caught}


def run(trail: str | Path, labels_path: str | Path, quantile: float = 0.995) -> dict:
    split = prepare(trail, labels_path)
    y = split.test.label.to_numpy()
    results, scores = {}, {}
    hits = rule_hits(split, split.test)
    rule_flag = np.array([bool(h) for h in hits])
    results["rules"] = _metrics(y, rule_flag, split.test, None)
    for model in (IForest(), IdentityBaseline(), Ensemble()):
        model.fit(split.train)
        thr = np.quantile(model.score(split.train), quantile)
        s = model.score(split.test)
        scores[model.name] = s
        results[model.name] = _metrics(y, s > thr, split.test, s)
    ens = scores["ensemble (forest + baseline)"]
    thr = np.quantile(Ensemble().fit(split.train).score(split.train), quantile)
    combined = rule_flag | (ens > thr)
    results["rules + ensemble"] = _metrics(y, combined, split.test, None)
    all_scen = sorted({a["scenario"] for a in split.labels["attacks"]})
    return {"scenarios": all_scen, "test_windows": int(len(y)), "attack_windows": int(y.sum()),
            "threshold_quantile": quantile, "detectors": results}


def markdown(res: dict) -> str:
    lines = ["| Detector | Precision | Recall | F1 | PR-AUC | False alerts/day | " +
             " | ".join(res["scenarios"]) + " |",
             "|---|---|---|---|---|---|" + "---|" * len(res["scenarios"])]
    for name, m in res["detectors"].items():
        marks = " | ".join("yes" if s in m["scenarios_caught"] else "no" for s in res["scenarios"])
        auc = "-" if m["pr_auc"] is None else m["pr_auc"]
        lines.append(f"| {name} | {m['precision']} | {m['recall']} | {m['f1']} | {auc} | "
                     f"{m['false_alerts_per_day']} | {marks} |")
    return "\n".join(lines) + "\n"
