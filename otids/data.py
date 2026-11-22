"""Validate flow data, reserve evaluation rows, and clean training rows."""
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.model_selection import GroupShuffleSplit

from .common import CATEGORICAL, FEATURES, NUMERIC, SCHEMA, SEED, sha256


def read_dataset(path):
    try:
        raw = pd.read_csv(path, low_memory=False)
    except Exception as exc:
        raise ValueError("CSV illisible : vérifier l'encodage UTF-8 et le séparateur virgule.") from exc
    required = FEATURES + ["label", "type", "src_ip", "dst_ip"]
    missing = sorted(set(required) - set(raw.columns))
    if missing:
        raise ValueError("Colonnes absentes : " + ", ".join(missing))
    if len(raw) < 100 or len(raw) > 500_000:
        raise ValueError("Le corpus doit contenir entre 100 et 500 000 lignes.")
    nulls = {c: int(raw[c].isna().sum()) for c in required}
    for column in NUMERIC + ["label"]:
        value = pd.to_numeric(raw[column], errors="coerce")
        invalid = ~np.isfinite(value) | (value < 0) | (value > 1e12)
        if column != "duration":
            invalid |= value.mod(1).ne(0)
        if column == "dst_port":
            invalid |= value.gt(65535)
        if column == "label":
            invalid |= ~value.isin([0, 1])
        if invalid.any():
            raise ValueError(f"{column} : {int(invalid.sum())} valeur(s) invalide(s), première ligne CSV {int(np.flatnonzero(invalid)[0]) + 2}.")
        raw[column] = value.astype(float if column == "duration" else "int64")
    for column in CATEGORICAL + ["type", "src_ip", "dst_ip"]:
        if raw[column].isna().any() or raw[column].astype(str).str.len().gt(128).any():
            raise ValueError(f"{column} : catégorie manquante ou trop longue.")
        raw[column] = raw[column].astype(str).str.strip()
        if raw[column].eq("").any():
            raise ValueError(f"{column} : catégorie vide.")
    if set(raw.label.unique()) != {0, 1}:
        raise ValueError("Le corpus doit contenir les deux classes normal (0) et attaque (1).")
    if ((raw.type == "normal") != (raw.label == 0)).any():
        raise ValueError("Incohérence entre label et type (normal correspond à label=0).")
    # IPs define the split only; neither raw addresses nor their hashes are ML features.
    endpoints = {ip: hashlib.sha256(ip.encode()).hexdigest() for ip in set(raw.src_ip) | set(raw.dst_ip)}
    pairs = [tuple(sorted(pair)) for pair in zip(raw.src_ip, raw.dst_ip)]
    frame = raw[FEATURES + ["label", "type"]].copy()
    frame["group"] = [hashlib.sha256("|".join(pair).encode()).hexdigest() for pair in pairs]
    frame["endpoint_a"] = [endpoints[pair[0]] for pair in pairs]
    frame["endpoint_b"] = [endpoints[pair[1]] for pair in pairs]
    frame["fingerprint"] = pd.util.hash_pandas_object(frame[FEATURES], index=False).astype(str)
    types = {str(k): int(v) for k, v in frame.type.value_counts().items()}
    quality = {
        "source_filename": Path(path).name, "sha256": sha256(path), "schema": SCHEMA, "preparation": "split-before-cleaning-v1",
        "rows_raw": len(raw), "rows_clean": len(frame), "missing_values": nulls,
        "exact_duplicates_raw": int(raw.duplicated().sum()),
        "ambiguous_feature_rows_removed": 0,
        "within_group_duplicates_removed": 0,
        "classes_raw": types, "classes_clean": types,
        "groups": int(frame.group.nunique()),
        "numeric_summary": frame[NUMERIC].describe().round(4).to_dict(),
        "categorical_counts": {c: {str(k): int(v) for k, v in frame[c].value_counts().items()} for c in CATEGORICAL},
        "limitation": "Ce CSV ne contient pas d'horodatage : séparation par paire d'hôtes, sans validation temporelle. Les IP ne sont pas des variables du modèle.",
    }
    return frame, quality


def clean_training(frame, evaluation):
    """Remove shared vectors and label conflicts from training only."""
    isolated = frame[~frame.fingerprint.isin(evaluation.fingerprint)]
    conflicts = isolated.groupby("fingerprint").label.nunique()
    unambiguous = isolated[~isolated.fingerprint.isin(conflicts[conflicts.gt(1)].index)]
    cleaned = unambiguous.drop_duplicates(subset=["group", "fingerprint"])
    return cleaned, {
        "shared_vectors_removed": len(frame) - len(isolated),
        "conflicting_labels_removed": len(isolated) - len(unambiguous),
        "within_group_duplicates_removed": len(unambiguous) - len(cleaned),
    }


def validation_folds(development, seed=SEED):
    splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=seed)
    for train_idx, val_idx in splitter.split(development, development.label, development.group):
        validation = development.iloc[val_idx]
        train, cleaning = clean_training(development.iloc[train_idx], validation)
        if train.label.nunique() != 2 or validation.label.nunique() != 2:
            raise ValueError("Validation groupée impossible : prévoir davantage de groupes pour les deux classes.")
        yield train, validation, cleaning


def split_dataset(frame, seed=SEED, *, clean=True, group_name="Paires d'hôtes bidirectionnelles"):
    """Reserve two untouched partitions, then remove overlap from development."""
    train_idx, hold_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.4, random_state=seed).split(frame, groups=frame.group))
    development, hold = frame.iloc[train_idx], frame.iloc[hold_idx]
    val_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=seed + 1).split(hold, groups=hold.group))
    validation, test = hold.iloc[val_idx].copy(), hold.iloc[test_idx].copy()
    counts_before = [len(development), len(validation), len(test)]
    isolation = pd.concat([validation, test])
    if clean:
        train, cleaning = clean_training(development, isolation)
    else:
        train = development[~development.fingerprint.isin(isolation.fingerprint)]
        cleaning = {"shared_vectors_removed": len(development) - len(train)}
    splits = {"train": train, "validation": validation, "test": test}
    for name, part in splits.items():
        if len(part) < 20 or part.label.nunique() != 2:
            raise ValueError(f"Partition {name} insuffisante après séparation : fournir un corpus plus diversifié.")
    audit = {
        "method": f"{group_name} (60/20/20 des groupes). Validation de diagnostic et test interne conservés intacts. Les chevauchements de vecteurs sont retirés de l'entraînement",
        "seed": seed, "rows_before_cross_split_purge": dict(zip(splits, counts_before)),
        "training_cleaning": cleaning,
        "partitions": {name: {"rows": len(part), "groups": int(part.group.nunique()), "attacks": int(part.label.sum()), "normal": int((part.label == 0).sum()), "classes": {str(k): int(v) for k, v in part.type.value_counts().items()}} for name, part in splits.items()},
        "group_overlap": {}, "feature_overlap": {},
    }
    for a, b in [("train", "validation"), ("train", "test"), ("validation", "test")]:
        audit["group_overlap"][f"{a}/{b}"] = len(set(splits[a].group) & set(splits[b].group))
        audit["feature_overlap"][f"{a}/{b}"] = len(set(splits[a].fingerprint) & set(splits[b].fingerprint))
    if {"endpoint_a", "endpoint_b"} <= set(frame.columns):
        train_endpoints = set(train.endpoint_a) | set(train.endpoint_b)
        test_endpoints = set(test.endpoint_a) | set(test.endpoint_b)
        audit["train_test_endpoints"] = {
            "shared_endpoints": len(train_endpoints & test_endpoints),
            "test_endpoints": len(test_endpoints),
            "test_flows_with_seen_endpoint": int((test.endpoint_a.isin(train_endpoints) | test.endpoint_b.isin(train_endpoints)).sum()),
        }
    return splits, audit
