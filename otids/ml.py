import importlib.metadata
import json
import platform
import subprocess
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (auc, average_precision_score, classification_report, confusion_matrix,
    f1_score, precision_recall_curve, precision_score, recall_score, roc_auc_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder
from sklearn.tree import DecisionTreeClassifier

from .common import CATEGORICAL, FEATURES, NUMERIC, ROOT, SCHEMA, SEED, now, save_json, sha256
from .data import split_dataset


def metrics(y, score, threshold, types=None):
    pred = (score >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    precision, recall, _ = precision_recall_curve(y, score)
    result = {"n": len(y), "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)), "f1": float(f1_score(y, pred, zero_division=0)),
        "average_precision": float(average_precision_score(y, score)),
        "pr_auc": float(auc(recall[::-1], precision[::-1])), "roc_auc": float(roc_auc_score(y, score)),
        "false_positive_rate": float(fp / max(1, tn + fp)), "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "classification_report": classification_report(y, pred, labels=[0, 1], target_names=["normal", "attaque"], output_dict=True, zero_division=0)}
    if types is not None:
        result["attack_detection"] = {str(kind): {"support": int((types == kind).sum()), "alert_rate": float(pred[np.asarray(types == kind)].mean())} for kind in sorted(set(types))}
    return result


def choose_threshold(y, scores):
    # Predeclared operational target; validation only. A failed target stays visible.
    candidates = []
    for threshold in np.linspace(0.05, 1.0, 96):
        p = scores >= threshold
        fpr = float(p[np.asarray(y) == 0].mean())
        recall = float(p[np.asarray(y) == 1].mean())
        f1 = float(f1_score(y, p, zero_division=0))
        candidates.append({"threshold": float(threshold), "fpr": fpr, "recall": recall, "f1": f1})
    eligible = [c for c in candidates if c["fpr"] <= 0.05]
    selected = max(eligible, key=lambda c: (c["recall"], c["f1"], c["threshold"])) if eligible else min(candidates, key=lambda c: (c["fpr"], -c["recall"]))
    return selected, candidates


def train(frame, quality, output, run_id, progress=lambda _: None):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    started = now()
    splits, split_audit = split_dataset(frame)
    save_json(output / "split_audit.json", split_audit)
    for name, part in splits.items():
        part[["group", "fingerprint"]].to_csv(output / f"{name}_membership.csv", index=False)
    train_set, validation, test = (splits[n] for n in ["train", "validation", "test"])
    estimators = {
        "Arbre de référence": DecisionTreeClassifier(max_depth=6, min_samples_leaf=20, class_weight="balanced", random_state=SEED),
        "Forêt aléatoire": RandomForestClassifier(n_estimators=120, max_depth=18, min_samples_leaf=3, class_weight="balanced", random_state=SEED, n_jobs=2),
    }
    fitted, comparison = {}, []
    for name, estimator in estimators.items():
        progress(f"Entraînement : {name}")
        prep = ColumnTransformer([
            ("numeric", FunctionTransformer(np.log1p, feature_names_out="one-to-one"), NUMERIC),
            ("categorical", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CATEGORICAL),
        ])
        model = Pipeline([("preprocessing", prep), ("classifier", estimator)])
        start = time.perf_counter()
        model.fit(train_set[FEATURES], train_set.label)
        duration = time.perf_counter() - start
        score = model.predict_proba(validation[FEATURES])[:, 1]
        threshold, curve = choose_threshold(validation.label, score)
        entry = {"name": name, "training_seconds": round(duration, 4), "parameters": estimator.get_params(),
            "threshold": threshold["threshold"], "validation": metrics(validation.label, score, threshold["threshold"], validation.type),
            "validation_fpr_target_met": threshold["fpr"] <= 0.05, "threshold_search": curve}
        fitted[name] = model
        comparison.append(entry)
    # Select without opening test scores.
    selected = max(comparison, key=lambda x: (x["validation_fpr_target_met"], x["validation"]["recall"] if x["validation_fpr_target_met"] else -x["validation"]["false_positive_rate"], x["validation"]["f1"]))
    progress("Évaluation finale du modèle sélectionné sur test")
    model = fitted[selected["name"]]
    test_scores = model.predict_proba(test[FEATURES])[:, 1]
    normal = train_set[train_set.label == 0]
    reference = {c: float(normal[c].median()) for c in NUMERIC}
    reference.update({c: str(normal[c].mode().iloc[0]) for c in CATEGORICAL})
    importances = model.named_steps["classifier"].feature_importances_
    importance = {c: float(importances[i]) for i, c in enumerate(NUMERIC)}
    offset = len(NUMERIC)
    for col, cats in zip(CATEGORICAL, model.named_steps["preprocessing"].named_transformers_["categorical"].categories_):
        importance[col] = float(importances[offset:offset + len(cats)].sum())
        offset += len(cats)
    bundle = {"schema": SCHEMA, "run_id": run_id, "pipeline": model, "threshold": selected["threshold"], "reference": reference}
    joblib.dump(bundle, output / "model.joblib", compress=3)
    loaded = joblib.load(output / "model.joblib")
    probe = test[FEATURES].head(20)
    before_reload = model.predict_proba(probe)[:, 1]
    after_reload = loaded["pipeline"].predict_proba(probe)[:, 1]
    reload_decisions_match = bool(np.array_equal(before_reload >= selected["threshold"], after_reload >= selected["threshold"]))
    reload_matches = bool(np.allclose(before_reload, after_reload, rtol=0, atol=1e-12) and reload_decisions_match)
    timings = []
    for i in range(min(60, len(test))):
        t = time.perf_counter()
        model.predict_proba(test[FEATURES].iloc[[i]])
        timings.append((time.perf_counter() - t) * 1000)
    # Replay sample is explicitly a demonstration, not a second independent test.
    test.sample(n=min(1000, len(test)), random_state=SEED)[FEATURES + ["label", "type"]].to_csv(output / "replay.csv", index=False)
    pd.DataFrame({"fingerprint": test.fingerprint, "label": test.label, "type": test.type, "score": test_scores, "prediction": (test_scores >= selected["threshold"]).astype(int)}).to_csv(output / "test_predictions.csv", index=False)
    try:
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        revision = "unavailable"
    source_hashes = {str(p.relative_to(ROOT)): sha256(p) for p in sorted((ROOT / "otids").rglob("*.py"))}
    report = {"run_id": run_id, "started_at": started, "completed_at": now(), "schema": SCHEMA,
        "dataset": quality, "split": split_audit, "seed": SEED,
        "selection_rule": "Sur validation : FPR <= 5%, puis rappel maximal, puis F1 ; sinon FPR minimal. Test évalué uniquement après sélection.",
        "models": comparison, "selected_model": selected["name"], "threshold": selected["threshold"],
        "test": metrics(test.label, test_scores, selected["threshold"], test.type),
        "feature_importance": importance, "model_sha256": sha256(output / "model.joblib"),
        "reload_predictions_identical": reload_decisions_match,
        "reload_scores_equivalent": reload_matches, "reload_score_atol": 1e-12,
        "reload_max_score_delta": float(np.max(np.abs(before_reload - after_reload))),
        "inference_p95_ms": float(np.percentile(timings, 95)),
        "git_base_commit": revision, "source_sha256": source_hashes, "python": platform.python_version(),
        "dependencies": {n: importlib.metadata.version(n) for n in ["scikit-learn", "pandas", "numpy", "joblib"]},
        "limitations": ["Corpus de laboratoire IoT/IIoT, sans preuve de généralisation à un réseau OT en production.",
            "Absence d'horodatage dans le CSV : aucune validation temporelle ni mesure d'alertes par heure de trafic réel.",
            "Les partitions par paires d'hôtes peuvent avoir des distributions de classes très différentes.",
            "Classification binaire uniquement ; la catégorie d'attaque du corpus n'est jamais une prédiction.",
            "Score non calibré ; les explications par remplacement de variable ne prouvent pas une causalité."]}
    save_json(output / "report.json", report)
    return report


class Detector:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.report = json.loads((self.directory / "report.json").read_text(encoding="utf-8"))
        if self.report["schema"] != SCHEMA or sha256(self.directory / "model.joblib") != self.report["model_sha256"]:
            raise ValueError("Artefact incompatible ou empreinte invalide.")
        # Only locally trained, hash-checked bundles may reach this loader.
        self.bundle = joblib.load(self.directory / "model.joblib")
        if self.bundle["schema"] != SCHEMA or self.bundle["run_id"] != self.report["run_id"]:
            raise ValueError("Métadonnées et artefact incompatibles.")

    def predict(self, flows, explain=True):
        frame = pd.DataFrame(flows)[FEATURES]
        score = self.bundle["pipeline"].predict_proba(frame)[:, 1]
        results = []
        for i, flow in enumerate(flows):
            item = {"score": float(score[i]), "prediction": "attaque" if score[i] >= self.bundle["threshold"] else "normal",
                "threshold": self.bundle["threshold"], "model_id": self.bundle["run_id"], "explanation": []}
            if explain and item["prediction"] == "attaque":
                alternatives = []
                for col in FEATURES:
                    replacement = dict(flow)
                    replacement[col] = self.bundle["reference"][col]
                    alternatives.append(replacement)
                changed = self.bundle["pipeline"].predict_proba(pd.DataFrame(alternatives)[FEATURES])[:, 1]
                impacts = sorted(zip(FEATURES, score[i] - changed), key=lambda pair: abs(pair[1]), reverse=True)[:3]
                item["explanation"] = [{"feature": col, "value": flow[col], "normal_reference": self.bundle["reference"][col], "score_delta": float(delta)} for col, delta in impacts]
            results.append(item)
        return results
