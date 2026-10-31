"""Exploratory profile of the raw CSV (all columns), complementing the quality report of data.read_dataset."""
from pathlib import Path

import pandas as pd

from .common import CATEGORICAL, FEATURES, NUMERIC, now, sha256
from .threats import INDUSTRIAL_PORTS

# Zeek writes "-" for a field that is not set for this connection.
PLACEHOLDERS = {"-", ""}
APPLICATION_PREFIXES = ("dns_", "ssl_", "http_", "weird_")


def role(column):
    if column in FEATURES:
        return "variable", "Métadonnée de flux du contrat ton-flow-v1."
    if column in ("label", "type"):
        return "cible", "Vérité terrain : label binaire et catégorie d'attaque. Jamais une entrée du modèle."
    if column in ("src_ip", "dst_ip"):
        return "séparation", "Sert uniquement à grouper les paires d'hôtes pour le découpage ; mémorisable, donc exclue."
    if column == "src_port":
        return "exclue", "Port source éphémère choisi par le client : peu informatif et propre au banc d'essai."
    if column.startswith(APPLICATION_PREFIXES):
        return "exclue", "Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3)."
    return "exclue", "Hors contrat de flux ton-flow-v1."


def explore(path):
    path = Path(path)
    raw = pd.read_csv(path, low_memory=False)
    columns = {}
    for name in raw.columns:
        series = raw[name]
        numeric = pd.api.types.is_numeric_dtype(series)
        placeholders = 0 if numeric else int(series.astype(str).str.strip().isin(PLACEHOLDERS).sum())
        kind, reason = role(name)
        unique = int(series.nunique(dropna=True))
        columns[name] = {"type": "numérique" if numeric else "catégorielle", "missing": int(series.isna().sum()),
            "placeholders": placeholders, "unset_rate": float((series.isna().sum() + placeholders) / max(1, len(raw))),
            "unique": unique, "constant": unique <= 1, "role": kind, "reason": reason,
            "top": {str(k): int(v) for k, v in series.astype(str).value_counts().head(5).items()}}
    profile = {"source_filename": path.name, "sha256": sha256(path), "generated_at": now(),
        "rows": len(raw), "columns": len(raw.columns), "exact_duplicates": int(raw.duplicated().sum()),
        "feature_duplicates": int(raw.duplicated(subset=[c for c in FEATURES if c in raw]).sum()),
        "column_profile": columns}
    if {"label", "type"} <= set(raw.columns):
        labels = raw.label.value_counts()
        profile["classes"] = {"normal": int(labels.get(0, 0)), "attaque": int(labels.get(1, 0)),
            "imbalance_ratio": float(labels.max() / max(1, labels.min())),
            "types": {str(k): int(v) for k, v in raw.type.value_counts().items()}}
    if "dst_port" in raw:
        # Whether the corpus can exercise the industrial scenarios of docs/07 at all.
        profile["industrial_ports"] = {f"{name} ({port})": int((raw.dst_port == port).sum()) for port, name in INDUSTRIAL_PORTS.items()}
    present = [c for c in NUMERIC if c in raw and pd.api.types.is_numeric_dtype(raw[c])]
    profile["numeric_distribution"] = {c: {"min": float(raw[c].min()), "median": float(raw[c].median()),
        "p99": float(raw[c].quantile(.99)), "max": float(raw[c].max()), "skew": float(raw[c].skew())} for c in present}
    if "type" in raw:
        profile["median_by_type"] = {str(k): {c: float(v) for c, v in row.items()} for k, row in raw.groupby("type")[present].median().iterrows()}
        cats = [c for c in CATEGORICAL if c in raw]
        profile["top_category_by_type"] = {str(k): {c: str(part[c].mode().iloc[0]) for c in cats} for k, part in raw.groupby("type")}
    return profile
