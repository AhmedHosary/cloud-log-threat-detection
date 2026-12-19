"""Unsupervised detectors trained on normal behavior only."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .features import FEATURES


def _x(df: pd.DataFrame) -> np.ndarray:
    return np.log1p(df[FEATURES].to_numpy(dtype=float))


class IForest:
    name = "isolation forest"

    def fit(self, train: pd.DataFrame) -> IForest:
        self.model = IsolationForest(n_estimators=300, contamination="auto", random_state=0).fit(_x(train))
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return -self.model.score_samples(_x(df))  # higher = more anomalous


class IdentityBaseline:
    """Robust z-score of each feature against the identity's own history (median and MAD)."""

    name = "per-identity baseline"

    def fit(self, train: pd.DataFrame) -> IdentityBaseline:
        x = pd.DataFrame(_x(train), columns=FEATURES)
        x["identity"] = train["identity"].to_numpy()
        self.med = x.groupby("identity")[FEATURES].median()
        mad = x.groupby("identity")[FEATURES].agg(lambda c: (c - c.median()).abs().median())
        self.mad = mad.clip(lower=0.25)
        self.global_med = x[FEATURES].median()
        self.global_mad = (x[FEATURES] - self.global_med).abs().median().clip(lower=0.25)
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        x = pd.DataFrame(_x(df), columns=FEATURES)
        med = self.med.reindex(df["identity"]).fillna(self.global_med).to_numpy()
        mad = self.mad.reindex(df["identity"]).fillna(self.global_mad).to_numpy()
        z = (x.to_numpy() - med) / mad
        return np.clip(z, 0, None).max(axis=1)


class Ensemble:
    """Mean of the two detectors' scores, each scaled by its own training distribution."""

    name = "ensemble (forest + baseline)"

    def fit(self, train: pd.DataFrame) -> Ensemble:
        self.parts = [IForest().fit(train), IdentityBaseline().fit(train)]
        self.ref = [np.sort(p.score(train)) for p in self.parts]
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        pairs = list(zip(self.parts, self.ref, strict=True))
        ranks = [np.searchsorted(ref, p.score(df), side="right") / len(ref) for p, ref in pairs]
        # beyond-max scores keep growing so the strongest outliers rank first
        extra = [np.maximum(p.score(df) - ref[-1], 0) / (abs(ref[-1]) + 1e-9) for p, ref in pairs]
        return np.mean(ranks, axis=0) + np.mean(extra, axis=0)
