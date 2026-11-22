import importlib.metadata
import json
import platform
import subprocess
import time
import unicodedata
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.base import clone
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, auc, average_precision_score, classification_report, confusion_matrix,
    f1_score, precision_recall_curve, precision_score, recall_score, roc_auc_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from .common import CATEGORICAL, FEATURES, NUMERIC, ROOT, SCHEMA, SEED, now, save_json, sha256
from .data import clean_training, split_dataset, validation_folds

FPR_TARGET = 0.05


def metrics(y, score, threshold, types=None):
    pred = (score >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    precision, recall, _ = precision_recall_curve(y, score)
    result = {"n": len(y), "accuracy": float(accuracy_score(y, pred)), "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)), "f1": float(f1_score(y, pred, zero_division=0)),
        "average_precision": float(average_precision_score(y, score)),
        "pr_auc": float(auc(recall[::-1], precision[::-1])), "roc_auc": float(roc_auc_score(y, score)),
        "false_positive_rate": float(fp / max(1, tn + fp)), "false_positives": int(fp), "false_negatives": int(fn),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "classification_report": classification_report(y, pred, labels=[0, 1], target_names=["normal", "attaque"], output_dict=True, zero_division=0)}
    if types is not None:
        # For "normal" the alerts are false positives; for attack types, support - alerts are missed attacks.
        result["attack_detection"] = {str(kind): {"support": int((types == kind).sum()), "alerts": int(pred[np.asarray(types == kind)].sum()),
            "alert_rate": float(pred[np.asarray(types == kind)].mean())} for kind in sorted(set(types))}
    return result


def build_pipeline(estimator, scale=False):
    # log1p tames heavy-tailed byte/packet counts; scaling only matters for the linear model.
    log = FunctionTransformer(np.log1p, feature_names_out="one-to-one")
    numeric = Pipeline([("log", log), ("scale", StandardScaler())]) if scale else log
    prep = ColumnTransformer([
        ("numeric", numeric, NUMERIC),
        ("categorical", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CATEGORICAL),
    ])
    return Pipeline([("preprocessing", prep), ("classifier", estimator)])


def slug(name):
    """File name of a candidate artifact: "Forêt aléatoire" -> "foret-aleatoire"."""
    return unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower().replace(" ", "-")


def candidates():
    """Same preprocessing contract, same split and same selection rule for every model."""
    return {
        "Régression logistique": (LogisticRegression(max_iter=2000, class_weight="balanced", random_state=SEED), True),
        "Arbre de référence": (DecisionTreeClassifier(max_depth=6, min_samples_leaf=20, class_weight="balanced", random_state=SEED), False),
        "Forêt aléatoire": (RandomForestClassifier(n_estimators=120, max_depth=18, min_samples_leaf=3, class_weight="balanced", random_state=SEED, n_jobs=2), False),
        # scikit-learn's histogram gradient boosting: same family as XGBoost/LightGBM, no extra dependency.
        "Gradient boosting": (HistGradientBoostingClassifier(max_iter=200, early_stopping=False, learning_rate=0.1, class_weight="balanced", random_state=SEED), False),
    }


def threshold_rank(entry):
    return (
        entry["worst_fpr"] <= FPR_TARGET,
        entry["mean_recall"] if entry["worst_fpr"] <= FPR_TARGET else -entry["worst_fpr"],
        entry["f1"],
        -entry["worst_fpr"],
        entry["threshold"],
    )


def choose_threshold(y, scores, fold_ids=None):
    """Maximize mean fold recall under a worst-fold false positive cap."""
    y = np.asarray(y)
    scores = np.asarray(scores)
    fold_ids = np.zeros(len(y), dtype=int) if fold_ids is None else np.asarray(fold_ids)
    thresholds = np.linspace(0, 1, 201)
    normal = []
    attacks = []
    fold_normals = []
    fold_attacks = []
    for fold in np.unique(fold_ids):
        normal_scores = np.sort(scores[(fold_ids == fold) & (y == 0)])
        attack_scores = np.sort(scores[(fold_ids == fold) & (y == 1)])
        if not len(normal_scores) or not len(attack_scores):
            raise ValueError("Les deux classes sont nécessaires dans chaque pli de validation.")
        fold_normals.append(len(normal_scores))
        fold_attacks.append(len(attack_scores))
        normal.append(len(normal_scores) - np.searchsorted(normal_scores, thresholds))
        attacks.append(len(attack_scores) - np.searchsorted(attack_scores, thresholds))
    fp, tp = np.array(normal), np.array(attacks)
    fold_normals, fold_attacks = np.array(fold_normals), np.array(fold_attacks)
    curve = []
    for i, threshold in enumerate(thresholds):
        fpr = fp[:, i] / fold_normals
        recall = tp[:, i] / fold_attacks
        true_positives, false_positives = tp[:, i].sum(), fp[:, i].sum()
        curve.append({
            "threshold": float(threshold),
            "fpr": float(false_positives / fold_normals.sum()),
            "recall": float(true_positives / fold_attacks.sum()),
            "mean_recall": float(recall.mean()),
            "worst_fpr": float(fpr.max()),
            "f1": float(2 * true_positives / (fold_attacks.sum() + true_positives + false_positives)),
            "fold_fpr": fpr.tolist(),
            "fold_recall": recall.tolist(),
        })
    return max(curve, key=threshold_rank), curve


def train(frame, quality, output, run_id, progress=lambda _: None):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    started = now()
    simulated = quality.get("scope") == "simulation_ot"
    group_name = "Sessions simulées" if simulated else "Paires d'hôtes bidirectionnelles"
    splits, split_audit = split_dataset(frame, clean=False, group_name=group_name)
    development, validation, test = (splits[n] for n in ["train", "validation", "test"])
    folds = list(validation_folds(development))
    train_set, cleaning = clean_training(development, development.iloc[:0])
    if len(train_set) < 20 or train_set.label.nunique() != 2:
        raise ValueError("Entraînement insuffisant après nettoyage : fournir un corpus plus diversifié.")
    cleaning["shared_vectors_removed"] = split_audit["training_cleaning"]["shared_vectors_removed"]
    split_audit["training_cleaning"] = cleaning
    split_audit["partitions"]["train"] = {
        "rows": len(train_set), "groups": int(train_set.group.nunique()), "attacks": int(train_set.label.sum()),
        "normal": int(train_set.label.eq(0).sum()), "classes": {str(k): int(v) for k, v in train_set.type.value_counts().items()},
    }
    split_audit["selection_folds"] = [
        {"fold": i + 1, "train_rows": len(tr), "validation_rows": len(val), "normal": int(val.label.eq(0).sum()),
         "attacks": int(val.label.eq(1).sum()), "groups": int(val.group.nunique()), "training_cleaning": audit}
        for i, (tr, val, audit) in enumerate(folds)
    ]
    splits["train"] = train_set
    save_json(output / "split_audit.json", split_audit)
    for name, part in splits.items():
        part[["group", "fingerprint"]].to_csv(output / f"{name}_membership.csv", index=False)
    out_of_fold = pd.concat([val for _, val, _ in folds])
    fold_ids = np.concatenate([np.full(len(val), i) for i, (_, val, _) in enumerate(folds)])
    normal = train_set[train_set.label == 0]
    reference = {c: float(normal[c].median()) for c in NUMERIC}
    reference.update({c: str(normal[c].mode().iloc[0]) for c in CATEGORICAL})
    (output / "candidates").mkdir(exist_ok=True)
    fitted, comparison = {}, []
    for name, (estimator, scale) in candidates().items():
        progress(f"Entraînement : {name}")
        start = time.perf_counter()
        fold_scores = []
        for fold_train, fold_val, _ in folds:
            fold_model = build_pipeline(clone(estimator), scale)
            fold_model.fit(fold_train[FEATURES], fold_train.label)
            fold_scores.append(fold_model.predict_proba(fold_val[FEATURES])[:, 1])
        score = np.concatenate(fold_scores)
        threshold, curve = choose_threshold(out_of_fold.label, score, fold_ids)
        model = build_pipeline(estimator, scale)
        model.fit(train_set[FEATURES], train_set.label)
        duration = time.perf_counter() - start
        start = time.perf_counter()
        validation_score = model.predict_proba(validation[FEATURES])[:, 1]
        batch_us = (time.perf_counter() - start) * 1e6 / len(validation)
        entry = {"name": name, "training_seconds": round(duration, 4), "batch_inference_us_per_flow": round(batch_us, 3),
            "parameters": estimator.get_params(),
            "threshold": threshold["threshold"],
            "validation": metrics(out_of_fold.label, score, threshold["threshold"], out_of_fold.type),
            "validation_fpr_target_met": threshold["worst_fpr"] <= FPR_TARGET, "selection": threshold, "threshold_search": curve,
            "diagnostic_validation": metrics(validation.label, validation_score, threshold["threshold"], validation.type)}
        # Every candidate is kept, with its own validation threshold, for later comparison or reuse.
        artifact = output / "candidates" / f"{slug(name)}.joblib"
        joblib.dump({"schema": SCHEMA, "run_id": run_id, "model_name": name, "pipeline": model,
            "threshold": threshold["threshold"], "reference": reference}, artifact, compress=3)
        entry["artifact"], entry["artifact_sha256"] = f"candidates/{artifact.name}", sha256(artifact)
        fitted[name] = model
        comparison.append(entry)
    selected = max(comparison, key=lambda entry: threshold_rank(entry["selection"]))
    model = fitted[selected["name"]]
    # Model-agnostic, per original column, on validation (never test): works for linear and tree models alike.
    progress("Importance des variables par permutation (validation)")
    sample = validation.sample(n=min(5000, len(validation)), random_state=SEED)
    permuted = permutation_importance(model, sample[FEATURES], sample.label, scoring="average_precision", n_repeats=5, random_state=SEED)
    importance = {c: float(permuted.importances_mean[i]) for i, c in enumerate(FEATURES)}
    bundle = {"schema": SCHEMA, "run_id": run_id, "model_name": selected["name"], "pipeline": model, "threshold": selected["threshold"], "reference": reference}
    joblib.dump(bundle, output / "model.joblib", compress=3)
    loaded = joblib.load(output / "model.joblib")
    probe = validation[FEATURES].head(20)
    before_reload = model.predict_proba(probe)[:, 1]
    after_reload = loaded["pipeline"].predict_proba(probe)[:, 1]
    reload_decisions_match = bool(np.array_equal(before_reload >= selected["threshold"], after_reload >= selected["threshold"]))
    reload_matches = bool(np.allclose(before_reload, after_reload, rtol=0, atol=1e-12) and reload_decisions_match)
    timings = []
    for i in range(min(60, len(validation))):
        t = time.perf_counter()
        model.predict_proba(validation[FEATURES].iloc[[i]])
        timings.append((time.perf_counter() - t) * 1000)
    validation.sample(n=min(1000, len(validation)), random_state=SEED)[FEATURES + ["label", "type"]].to_csv(output / "replay.csv", index=False)
    progress("Évaluation du modèle figé sur le test interne")
    test_scores = model.predict_proba(test[FEATURES])[:, 1]
    pd.DataFrame({"fingerprint": test.fingerprint, "label": test.label, "type": test.type, "score": test_scores, "prediction": (test_scores >= selected["threshold"]).astype(int)}).to_csv(output / "test_predictions.csv", index=False)
    try:
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        revision = "unavailable"
    source_hashes = {str(p.relative_to(ROOT)): sha256(p) for p in sorted((ROOT / "otids").rglob("*.py"))}
    report = {"run_id": run_id, "started_at": started, "completed_at": now(), "schema": SCHEMA,
        "dataset": quality, "split": split_audit, "seed": SEED,
        "selection_rule": "Sur trois plis groupés : FPR ≤ 5 % sur chaque pli, puis rappel moyen et F1 maximaux. Sinon, minimiser le pire FPR.",
        "evaluation_protocol": "split-before-cleaning-v1",
        "test_scope": "Simulation OT de développement" if simulated else "ToN_IoT rétrospectif",
        "models": comparison, "selected_model": selected["name"], "threshold": selected["threshold"],
        "test": metrics(test.label, test_scores, selected["threshold"], test.type),
        "feature_importance": importance,
        "feature_importance_method": "Permutation sur la validation de diagnostic (≤ 5 000 flux, 5 répétitions) : baisse moyenne de la précision moyenne (AP)",
        "model_sha256": sha256(output / "model.joblib"),
        "replay_sha256": sha256(output / "replay.csv"),
        "reload_predictions_identical": reload_decisions_match,
        "reload_scores_equivalent": reload_matches, "reload_score_atol": 1e-12,
        "reload_max_score_delta": float(np.max(np.abs(before_reload - after_reload))),
        "inference_p95_ms": float(np.percentile(timings, 95)),
        "git_base_commit": revision, "source_sha256": source_hashes, "python": platform.python_version(),
        "dependencies": {n: importlib.metadata.version(n) for n in ["scikit-learn", "pandas", "numpy", "joblib"]},
        "limitations": (["Simulation OT tabulaire. Les classes d'entraînement représentent les anomalies observables dans les flux.",
            "La décision ML ne couvre pas à elle seule les écarts d'autorisation ; ceux-ci requièrent un contexte d'observation."] if simulated else [
            "Laboratoire IoT/IIoT. L'évaluation ToN_IoT est rétrospective.",
            "Absence d'horodatage dans le CSV : aucune validation temporelle ni mesure d'alertes par heure de trafic réel.",
            "Les paires d'hôtes sont disjointes ; les hôtes individuels peuvent se retrouver dans plusieurs partitions."]) + [
            "Classification binaire uniquement ; la catégorie d'attaque du corpus n'est jamais une prédiction.",
            "Score non calibré ; les explications par remplacement de variable ne prouvent pas une causalité."]}
    save_json(output / "report.json", report)
    return report


class Detector:
    def __init__(self, directory, candidate=None):
        """Load the selected model, or with candidate="foret-aleatoire" (see slug) one of the kept candidates."""
        self.directory = Path(directory)
        self.report = json.loads((self.directory / "report.json").read_text(encoding="utf-8"))
        if candidate is None:
            path, expected = self.directory / "model.joblib", self.report["model_sha256"]
        else:
            entry = next((m for m in self.report["models"] if m.get("artifact") == f"candidates/{candidate}.joblib"), None)
            if entry is None:
                raise ValueError("Modèle candidat introuvable dans le rapport.")
            path, expected = self.directory / entry["artifact"], entry["artifact_sha256"]
        if self.report["schema"] != SCHEMA or sha256(path) != expected:
            raise ValueError("Artefact incompatible ou empreinte invalide.")
        # Only locally trained, hash-checked bundles may reach this loader.
        self.bundle = joblib.load(path)
        if self.bundle["schema"] != SCHEMA or self.bundle["run_id"] != self.report["run_id"]:
            raise ValueError("Métadonnées et artefact incompatibles.")

    def predict(self, flows, explain=True):
        frame = pd.DataFrame(flows)[FEATURES]
        score = self.bundle["pipeline"].predict_proba(frame)[:, 1]
        results = []
        for i, flow in enumerate(flows):
            item = {"score": float(score[i]), "prediction": "attaque" if score[i] >= self.bundle["threshold"] else "normal",
                "threshold": self.bundle["threshold"], "model_id": self.bundle["run_id"], "model_name": self.bundle.get("model_name"), "explanation": []}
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
