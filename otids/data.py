"""Validate and minimise the official ToN_IoT CSV before model training."""
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd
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
    pairs = ["|".join(sorted(pair)) for pair in zip(raw.src_ip, raw.dst_ip)]
    frame = raw[FEATURES + ["label", "type"]].copy()
    frame["group"] = [hashlib.sha256(p.encode()).hexdigest() for p in pairs]
    frame["fingerprint"] = pd.util.hash_pandas_object(frame[FEATURES], index=False).astype(str)
    conflicts = frame.groupby("fingerprint").label.nunique()
    ambiguous = set(conflicts[conflicts > 1].index)
    clean = frame[~frame.fingerprint.isin(ambiguous)].copy()
    conflict_rows = len(frame) - len(clean)
    before = len(clean)
    clean = clean.drop_duplicates(subset=["group", "fingerprint"]).reset_index(drop=True)
    quality = {
        "source_filename": Path(path).name, "sha256": sha256(path), "schema": SCHEMA,
        "rows_raw": len(raw), "rows_clean": len(clean), "missing_values": nulls,
        "exact_duplicates_raw": int(raw.duplicated().sum()),
        "ambiguous_feature_rows_removed": conflict_rows,
        "within_group_duplicates_removed": before - len(clean),
        "classes_raw": {str(k): int(v) for k, v in raw.type.value_counts().items()},
        "classes_clean": {str(k): int(v) for k, v in clean.type.value_counts().items()},
        "groups": int(clean.group.nunique()),
        "numeric_summary": clean[NUMERIC].describe().round(4).to_dict(),
        "categorical_counts": {c: {str(k): int(v) for k, v in clean[c].value_counts().items()} for c in CATEGORICAL},
        "limitation": "Ce CSV ne contient pas d'horodatage : séparation par paire d'hôtes, sans validation temporelle. Les IP ne sont pas des variables du modèle.",
    }
    return clean, quality


def split_dataset(frame, seed=SEED):
    """Hold out endpoint pairs, then purge identical feature vectors across partitions."""
    train_idx, hold_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.4, random_state=seed).split(frame, groups=frame.group))
    train, hold = frame.iloc[train_idx].copy(), frame.iloc[hold_idx].copy()
    val_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=seed + 1).split(hold, groups=hold.group))
    validation, test = hold.iloc[val_idx].copy(), hold.iloc[test_idx].copy()
    counts_before = [len(train), len(validation), len(test)]
    validation = validation[~validation.fingerprint.isin(set(train.fingerprint))]
    test = test[~test.fingerprint.isin(set(train.fingerprint) | set(validation.fingerprint))]
    splits = {"train": train, "validation": validation, "test": test}
    for name, part in splits.items():
        if len(part) < 20 or part.label.nunique() != 2:
            raise ValueError(f"Partition {name} insuffisante après séparation : fournir un corpus plus diversifié.")
    audit = {
        "method": "GroupShuffleSplit, paires d'hôtes bidirectionnelles, 60/20/20 des groupes ; purge des vecteurs identiques entre partitions",
        "seed": seed, "rows_before_cross_split_purge": dict(zip(splits, counts_before)),
        "partitions": {name: {"rows": len(part), "groups": int(part.group.nunique()), "attacks": int(part.label.sum()), "normal": int((part.label == 0).sum()), "classes": {str(k): int(v) for k, v in part.type.value_counts().items()}} for name, part in splits.items()},
        "group_overlap": {}, "feature_overlap": {},
    }
    for a, b in [("train", "validation"), ("train", "test"), ("validation", "test")]:
        audit["group_overlap"][f"{a}/{b}"] = len(set(splits[a].group) & set(splits[b].group))
        audit["feature_overlap"][f"{a}/{b}"] = len(set(splits[a].fingerprint) & set(splits[b].fingerprint))
        assert audit["group_overlap"][f"{a}/{b}"] == audit["feature_overlap"][f"{a}/{b}"] == 0
    return splits, audit
