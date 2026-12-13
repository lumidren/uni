"""The behavioural ML detector, its explanations and its evaluation (M06-02, M06-03, M06-05, E02).

Model: logistic regression, written from scratch (no scikit-learn), trained
with mini-batch gradient descent on standardised features.

Why logistic regression and not a deep network?
  * it trains in under a second on a laptop
  * its explanation is EXACT, not an approximation. For a linear model the
    SHAP value of feature i is  weight_i x (value_i - average_i).
    The contributions add up to the score, so the analyst sees precisely
    why an alert fired (M06-03).

Evaluation (M06-05): a labelled, balanced, mixed-OS test set the model never
saw in training gives TP, TN, FP, FN, precision, recall, F1, accuracy, and
the same numbers for every threshold so the false-alarm / sensitivity
trade-off can be read off a curve.

Concept drift (E02): the model also knows what its training data looked
like. A window that sits far outside that range, or whose score is in the
undecided middle, is flagged `uncertain` and sent to a human instead of
being trusted either way.
"""
from __future__ import annotations

import math
import random
from datetime import datetime, timedelta, timezone

from ..core.ids import now_utc
from ..lab import logsim
from .features import FEATURE_TECHNIQUE, FEATURES, NAMES, ml_view, vector, window_features
from .normalize import Normalizer

UNCERTAIN_BAND = (0.30, 0.75)
WINDOW_SEC = 300
NOVELTY_LIMIT = 1.5       # a count 50% above the highest normal value is "unfamiliar"
MODEL_VERSION = "blue-logreg-1.1"


def sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


# ------------------------------------------------------------------- dataset
def _static_normalizer() -> Normalizer:
    n = Normalizer()
    n.load_assets([{"ip": ip, "hostname": host, "asset_id": host} for host, ip in logsim.HOSTS.items()])
    return n


def sample_window(kind: str, variant: str, seed: int, normalizer: Normalizer, intensity: float = 1.0) -> dict | None:
    """Generate one labelled window: raw vendor logs -> parser -> ml_view -> features."""
    sim = logsim.LogSim(seed)
    t0 = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc) + timedelta(minutes=seed % 5000)
    malicious = kind in logsim.SCENARIOS
    entity = getattr(sim, kind)(t0, variant, intensity) if malicious else getattr(sim, kind)(t0)
    entity = normalizer.by_ip[entity]["hostname"] if entity in normalizer.by_ip else entity
    events = [normalizer.parse(src, line) for src, line in sim.lines()]
    mine = [ml_view(e) for e in events if e and (e["entity"] == entity or e["entity"] == f"mac:{entity}")]
    if not mine:
        return None
    last = max(e["timestamp_utc"] for e in mine)                       # same 5-minute window the live detector uses
    floor = (datetime.strptime(last, "%Y-%m-%dT%H:%M:%S.%fZ") - timedelta(seconds=WINDOW_SEC)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    mine = [e for e in mine if e["timestamp_utc"] >= floor[:23] + "Z"]
    feats = window_features(mine)
    return {"x": vector(feats), "features": feats, "y": 1 if malicious else 0, "kind": kind, "variant": variant,
            "platform": logsim.SCENARIOS[kind]["platform"] if malicious else logsim.BENIGN_PLATFORM[kind], "events": len(mine)}


def build_dataset(per_class: int = 720, seed: int = 418411419) -> list[dict]:
    """A balanced set: half benign windows, half attack windows across all eight scenarios."""
    rng, normalizer, data = random.Random(seed), _static_normalizer(), []
    scenarios = list(logsim.SCENARIOS)
    for i in range(per_class):
        kind = scenarios[i % len(scenarios)]
        intensity = rng.choice([0.25, 0.4, 0.6, 0.8, 1.0, 1.0, 1.2])     # includes weak, hard-to-see attacks
        row = sample_window(kind, "classic", rng.randrange(10 ** 9), normalizer, intensity)
        if row:
            data.append(row)
    for i in range(per_class):
        row = sample_window(logsim.BENIGN[i % len(logsim.BENIGN)], "classic", rng.randrange(10 ** 9), normalizer)
        if row:
            data.append(row)
    rng.shuffle(data)
    return data


# --------------------------------------------------------------------- model
class Detector:
    def __init__(self) -> None:
        self.weights = [0.0] * len(NAMES)
        self.bias = 0.0
        self.mean = [0.0] * len(NAMES)
        self.std = [1.0] * len(NAMES)
        self.benign_hi = [0.0] * len(NAMES)     # 99th percentile of each feature over BENIGN training windows
        self.benign_sd = [1.0] * len(NAMES)
        self.meta: dict = {}

    # -- training -----------------------------------------------------------
    def _standardise(self, x: list[float]) -> list[float]:
        return [(v - m) / s for v, m, s in zip(x, self.mean, self.std)]

    def fit(self, rows: list[dict], epochs: int = 60, lr: float = 0.15, l2: float = 0.002, seed: int = 7) -> None:
        n, d = len(rows), len(NAMES)
        self.mean = [sum(r["x"][j] for r in rows) / n for j in range(d)]
        self.std = [math.sqrt(sum((r["x"][j] - self.mean[j]) ** 2 for r in rows) / n) or 1.0 for j in range(d)]
        benign = [r["x"] for r in rows if r["y"] == 0]
        for j in range(d):
            column = sorted(b[j] for b in benign)
            self.benign_hi[j] = column[min(len(column) - 1, int(len(column) * 0.99))]
            mu = sum(column) / len(column)
            self.benign_sd[j] = math.sqrt(sum((v - mu) ** 2 for v in column) / len(column)) or 0.25
        data = [(self._standardise(r["x"]), r["y"]) for r in rows]
        rng = random.Random(seed)
        self.weights, self.bias = [0.0] * d, 0.0
        for epoch in range(epochs):
            rng.shuffle(data)
            step = lr / (1 + epoch * 0.05)
            for start in range(0, n, 32):
                batch = data[start:start + 32]
                grad_w, grad_b = [0.0] * d, 0.0
                for x, y in batch:
                    err = sigmoid(sum(w * v for w, v in zip(self.weights, x)) + self.bias) - y
                    grad_b += err
                    for j in range(d):
                        grad_w[j] += err * x[j]
                for j in range(d):
                    self.weights[j] -= step * (grad_w[j] / len(batch) + l2 * self.weights[j])
                self.bias -= step * grad_b / len(batch)

    # -- inference ----------------------------------------------------------
    def score(self, x: list[float]) -> float:
        return sigmoid(sum(w * v for w, v in zip(self.weights, self._standardise(x))) + self.bias)

    def explain(self, features: dict[str, float], top: int = 6) -> dict:
        """Exact linear SHAP values: contribution_i = weight_i * standardised_value_i (the baseline is the training mean)."""
        x = vector(features)
        z = self._standardise(x)
        contributions = [w * v for w, v in zip(self.weights, z)]
        logit = sum(contributions) + self.bias
        ranked = sorted(range(len(NAMES)), key=lambda j: -abs(contributions[j]))
        items = [{"name": NAMES[j], "meaning": FEATURES[NAMES[j]][0], "value": round(features[NAMES[j]], 3),
                  "typical": round(self._typical(j), 3), "contribution": round(contributions[j], 4),
                  "direction": "towards attack" if contributions[j] > 0 else "towards normal"}
                 for j in ranked[:top] if abs(contributions[j]) > 1e-6]
        max_z = max(abs(v) for v in z)
        far = NAMES[max(range(len(z)), key=lambda j: abs(z[j]))]
        # Novelty against NORMAL behaviour: how far above the benign 99th percentile is the most extreme feature?
        # For count features (log scale) exp(x - hi) is "how many times the highest normal value".
        excess = [math.exp(x[j] - self.benign_hi[j]) if FEATURES[NAMES[j]][1] else 1.0 for j in range(len(NAMES))]
        nov = max(range(len(NAMES)), key=lambda j: excess[j])
        return {"probability": round(sigmoid(logit), 4), "base_value": round(self.bias, 4), "logit": round(logit, 4),
                "features": items, "max_abs_z": round(max_z, 2), "most_unusual_feature": far,
                "novelty": round(excess[nov], 2), "novel_feature": NAMES[nov],
                "novel_value": round(features[NAMES[nov]], 3), "novel_normal_max": round(math.expm1(self.benign_hi[nov]), 1),
                "additive_check": round(sum(contributions) + self.bias - logit, 9)}

    def _typical(self, j: int) -> float:
        value = self.mean[j]
        return math.expm1(value) if FEATURES[NAMES[j]][1] else value

    def uncertainty(self, explanation: dict, drift_z: float, threshold: float = 0.5) -> dict:
        """Three independent reasons to distrust a score (E02). Any one sends the case to a human."""
        p = explanation["probability"]
        in_band = UNCERTAIN_BAND[0] <= p <= UNCERTAIN_BAND[1]
        out_of_range = explanation["max_abs_z"] > drift_z
        # The model says "normal", yet a feature is well beyond anything normal it was trained on.
        unfamiliar = p < threshold and explanation["novelty"] >= NOVELTY_LIMIT
        reasons = []
        if in_band:
            reasons.append(f"score {p:.2f} is in the undecided band {UNCERTAIN_BAND[0]:.2f}-{UNCERTAIN_BAND[1]:.2f}")
        if out_of_range:
            reasons.append(f"'{explanation['most_unusual_feature']}' is {explanation['max_abs_z']:.1f} standard deviations from "
                           f"the training data (limit {drift_z})")
        if unfamiliar:
            reasons.append(f"the model scores this as normal, but '{explanation['novel_feature']}' = {explanation['novel_value']:g} is "
                           f"{explanation['novelty']:.1f}x the highest value seen in normal training data "
                           f"({explanation['novel_normal_max']:g}): it matches neither known attacks nor known-normal behaviour")
        return {"uncertain": in_band or out_of_range or unfamiliar, "in_band": in_band, "out_of_distribution": out_of_range,
                "unfamiliar": unfamiliar, "reasons": reasons}

    def suspected_technique(self, explanation: dict) -> str | None:
        for item in explanation["features"]:
            if item["contribution"] > 0 and item["name"] in FEATURE_TECHNIQUE:
                return FEATURE_TECHNIQUE[item["name"]]
        return None

    # -- persistence --------------------------------------------------------
    def to_doc(self) -> dict:
        return {**self.meta, "version": MODEL_VERSION, "features": NAMES, "weights": self.weights, "bias": self.bias,
                "mean": self.mean, "std": self.std, "benign_hi": self.benign_hi, "benign_sd": self.benign_sd}

    @classmethod
    def from_doc(cls, doc: dict) -> "Detector":
        det = cls()
        det.weights, det.bias, det.mean, det.std = doc["weights"], doc["bias"], doc["mean"], doc["std"]
        det.benign_hi, det.benign_sd = doc["benign_hi"], doc["benign_sd"]
        det.meta = {k: v for k, v in doc.items() if k not in ("features", "weights", "bias", "mean", "std", "version",
                                                              "benign_hi", "benign_sd")}
        return det


# ---------------------------------------------------------------- evaluation
def confusion(scored: list[tuple[float, int]], threshold: float) -> dict:
    tp = sum(1 for p, y in scored if p >= threshold and y == 1)
    fp = sum(1 for p, y in scored if p >= threshold and y == 0)
    fn = sum(1 for p, y in scored if p < threshold and y == 1)
    tn = sum(1 for p, y in scored if p < threshold and y == 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"threshold": round(threshold, 2), "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
            "accuracy": round((tp + tn) / len(scored), 4) if scored else 0.0,
            "false_alarm_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def auc(scored: list[tuple[float, int]]) -> float:
    """Area under the ROC curve = chance that a random attack scores above a random benign window."""
    ranked = sorted(scored, key=lambda s: s[0])
    rank_sum, pos = 0.0, sum(y for _, y in scored)
    i = 0
    while i < len(ranked):
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        avg_rank = (i + j + 1) / 2
        rank_sum += avg_rank * sum(y for _, y in ranked[i:j])
        i = j
    neg = len(scored) - pos
    return round((rank_sum - pos * (pos + 1) / 2) / (pos * neg), 4) if pos and neg else 0.0


def train_and_evaluate(threshold: float = 0.5, drift_z: float = 6.0, per_class: int = 720, seed: int = 418411419) -> tuple[Detector, dict]:
    data = build_dataset(per_class, seed)
    cut = int(len(data) * 0.7)
    train, test = data[:cut], data[cut:]
    det = Detector()
    det.fit(train)
    scored = [(det.score(r["x"]), r["y"]) for r in test]
    by_platform = {}
    for platform in ("windows", "linux", "network", "web"):
        subset = [(det.score(r["x"]), r["y"]) for r in test if r["platform"] == platform]
        by_platform[platform] = confusion(subset, threshold) | {"samples": len(subset)}
    by_scenario = {}
    for kind in logsim.SCENARIOS:
        subset = [det.score(r["x"]) for r in test if r["kind"] == kind]
        by_scenario[kind] = {"samples": len(subset), "detected": sum(p >= threshold for p in subset),
                             "recall": round(sum(p >= threshold for p in subset) / len(subset), 3) if subset else 0.0}
    hard_benign = {}
    for kind in sorted(set(logsim.BENIGN)):
        subset = [det.score(r["x"]) for r in test if r["kind"] == kind]
        hard_benign[kind] = {"samples": len(subset), "false_alarms": sum(p >= threshold for p in subset)}
    # Unseen variants (E02): never in training. What does the model do with them?
    normalizer, rng, drift = _static_normalizer(), random.Random(seed + 1), {}
    for kind in logsim.SCENARIOS:
        outcome = {"alerted": 0, "escalated_uncertain": 0, "missed": 0, "samples": 0}
        for _ in range(20):
            row = sample_window(kind, "stealth", rng.randrange(10 ** 9), normalizer)
            if not row:
                continue
            exp = det.explain(row["features"])
            unc = det.uncertainty(exp, drift_z, threshold)
            outcome["samples"] += 1
            if unc["uncertain"]:
                outcome["escalated_uncertain"] += 1
            elif exp["probability"] >= threshold:
                outcome["alerted"] += 1
            else:
                outcome["missed"] += 1
        drift[kind] = outcome
    review_load = sum(1 for r in test if r["y"] == 0 and det.explain(r["features"])["probability"] < threshold
                      and det.uncertainty(det.explain(r["features"]), drift_z, threshold)["uncertain"])
    metrics = {
        "benign_sent_to_review": {"count": review_load, "of": sum(1 for r in test if r["y"] == 0)},
        "trained_utc": now_utc(), "seed": seed, "train_samples": len(train), "test_samples": len(test),
        "class_balance": {"train_malicious": sum(r["y"] for r in train), "train_benign": len(train) - sum(r["y"] for r in train),
                          "test_malicious": sum(r["y"] for r in test), "test_benign": len(test) - sum(r["y"] for r in test)},
        "threshold": threshold, "confusion": confusion(scored, threshold), "auc": auc(scored),
        "sweep": [confusion(scored, t / 20) for t in range(1, 20)],
        "by_platform": by_platform, "by_scenario": by_scenario, "benign_hard_cases": hard_benign,
        "unseen_variants": drift,
        "feature_weights": sorted(({"name": n, "meaning": FEATURES[n][0], "weight": round(w, 3)} for n, w in zip(NAMES, det.weights)),
                          key=lambda x: -abs(x["weight"])),
    }
    det.meta = metrics
    return det, metrics
