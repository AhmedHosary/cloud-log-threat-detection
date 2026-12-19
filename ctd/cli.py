"""ctd: simulate, evaluate, detect and triage.

  ctd simulate --out data/
  ctd evaluate --trail data/cloudtrail.json --labels data/labels.json --out results/
  ctd detect   --trail <your CloudTrail files or folder> --train-days 14 --out alerts/ [--engine ollama]
  ctd gateway  --audit audit.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from . import evaluate, gateway_audit, simulate, triage
from .features import windows
from .loader import load
from .models import IdentityBaseline
from .rules import window_rules


def cmd_detect(args) -> int:
    events = load(args.trail)
    win = windows(events)
    cutoff = win.window.min() + pd.Timedelta(days=args.train_days)
    train, test = win[win.window < cutoff], win[win.window >= cutoff]
    model = IdentityBaseline().fit(train)
    thr = np.quantile(model.score(train), args.quantile)
    scores = model.score(test)
    by_id = events.set_index("event_id")
    out = []
    for (_, row), s in zip(test.iterrows(), scores, strict=False):
        evs = by_id.loc[row.event_ids].reset_index()
        rules = window_rules(row, evs)
        if rules or s > thr:
            engine = triage.ollama if args.engine == "ollama" else triage.offline
            out.append(triage.to_dict(engine(row, evs, rules, float(s - thr))))
    Path(args.out).mkdir(parents=True, exist_ok=True)
    (Path(args.out) / "alerts.json").write_text(json.dumps(out, indent=2))
    for a in out:
        print(f"[{a['severity']:8}] {a['window']} {a['identity']}: "
              f"{', '.join(t['id'] for t in a['techniques'])} | {a['summary'][:110]}")
    print(f"{len(out)} alerts written to {args.out}/alerts.json")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ctd")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("simulate")
    s.add_argument("--out", default="data")
    s.add_argument("--seed", type=int, default=7)
    e = sub.add_parser("evaluate")
    e.add_argument("--trail", default="data/cloudtrail.json")
    e.add_argument("--labels", default="data/labels.json")
    e.add_argument("--out", default="results")
    d = sub.add_parser("detect")
    d.add_argument("--trail", nargs="+", required=True)
    d.add_argument("--train-days", type=int, default=14)
    d.add_argument("--quantile", type=float, default=0.995)
    d.add_argument("--engine", choices=["offline", "ollama"], default="offline")
    d.add_argument("--out", default="alerts")
    g = sub.add_parser("gateway")
    g.add_argument("--audit", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "simulate":
        trail, labels = simulate.generate(args.out, args.seed)
        print(f"wrote {trail} and {labels}")
    elif args.cmd == "evaluate":
        res = evaluate.run(args.trail, args.labels)
        Path(args.out).mkdir(parents=True, exist_ok=True)
        (Path(args.out) / "metrics.json").write_text(json.dumps(res, indent=2))
        md = evaluate.markdown(res)
        (Path(args.out) / "metrics.md").write_text(md)
        print(md)
    elif args.cmd == "detect":
        return cmd_detect(args)
    elif args.cmd == "gateway":
        for a in gateway_audit.alerts(args.audit):
            print(json.dumps(a))
    return 0


if __name__ == "__main__":
    sys.exit(main())
