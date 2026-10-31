"""Markdown reports (French) generated from the EDA profile and the training report; every figure comes from measured data."""
from .threats import CORPUS_THREATS, MIN_SUPPORT, RISKS


def pct(x):
    return f"{100 * x:.1f} %".replace(".", ",")


def dec(x, digits=3):
    return f"{x:.{digits}f}".replace(".", ",")


def num(x):
    return f"{int(x):,}".replace(",", " ")


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def eda_markdown(profile, quality):
    classes = profile.get("classes", {})
    total = max(1, profile["rows"])
    columns = profile["column_profile"]
    unset = [(name, c) for name, c in columns.items() if c["missing"] or c["placeholders"]]
    useless = [name for name, c in columns.items() if c["constant"] or c["unset_rate"] >= .95]
    numeric = [n for n, c in columns.items() if c["type"] == "numérique"]
    distribution = profile.get("numeric_distribution", {})
    medians = profile.get("median_by_type", {})
    shown = ["duration", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts", "dst_port"]
    parts = [
        f"# Rapport d'exploration des données : {profile['source_filename']}",
        f"Généré automatiquement le {profile['generated_at'][:10]} · SHA-256 `{profile['sha256']}`",
        "## 1. Vue d'ensemble",
        f"- {num(profile['rows'])} flux, {profile['columns']} colonnes ({len(numeric)} numériques, {profile['columns'] - len(numeric)} catégorielles).",
        f"- {num(profile['exact_duplicates'])} lignes strictement dupliquées ; {num(profile['feature_duplicates'])} lignes dont les variables du modèle répètent une ligne précédente.",
        "## 2. Classes et déséquilibre",
        table(["Classe", "Flux", "Part"], [[k, num(classes.get(k, 0)), pct(classes.get(k, 0) / total)] for k in ("normal", "attaque")]),
        f"Rapport majoritaire/minoritaire : {dec(classes.get('imbalance_ratio', 0), 2)}. Les attaques sont donc " +
            ("majoritaires dans ce corpus de laboratoire, à l'inverse d'un réseau OT réel où elles sont rares : l'accuracy seule ne suffit pas et le taux de faux positifs doit être suivi." if classes.get("attaque", 0) > classes.get("normal", 0) else "minoritaires : l'accuracy seule serait trompeuse."),
        table(["Type", "Flux", "Part"], [[k, num(v), pct(v / total)] for k, v in classes.get("types", {}).items()]),
        "## 3. Valeurs manquantes",
        "Zeek écrit `-` lorsqu'un champ n'est pas renseigné pour une connexion ; ces marqueurs sont comptés avec les valeurs vides.",
        table(["Colonne", "Vides", "Marqueurs « - »", "Part non renseignée"], [[n, num(c["missing"]), num(c["placeholders"]), pct(c["unset_rate"])] for n, c in unset]) if unset else "Aucune valeur manquante.",
        "Décision : les variables du modèle ne tolèrent aucune valeur vide (import refusé avec la ligne fautive). Pour `service`, `-` signifie « service non identifié » : c'est une catégorie légitime, conservée telle quelle.",
        "## 4. Colonnes : type, rôle et décision",
        table(["Colonne", "Type", "Distinctes", "Non renseignée", "Rôle", "Motif"], [[n, c["type"], num(c["unique"]), pct(c["unset_rate"]), c["role"], c["reason"]] for n, c in columns.items()]),
        f"Colonnes inutiles (constantes ou non renseignées à 95 % ou plus) : {', '.join(f'`{n}`' for n in useless) or 'aucune'}.",
        "## 5. Distribution des variables numériques retenues",
        table(["Variable", "Min", "Médiane", "99e centile", "Max", "Asymétrie"], [[n, dec(d["min"], 2), dec(d["median"], 2), dec(d["p99"], 2), dec(d["max"], 0), dec(d["skew"], 1)] for n, d in distribution.items()]),
        "Les compteurs d'octets et de paquets ont des queues très longues : le pipeline applique `log1p` avant l'apprentissage, et une standardisation pour le modèle linéaire.",
        "## 6. Profil médian par type de trafic",
        table(["Type"] + shown, [[k] + [dec(row[c], 2) for c in shown if c in row] for k, row in medians.items()]),
        table(["Type", "proto", "service", "conn_state"], [[k, v.get("proto", ""), v.get("service", ""), v.get("conn_state", "")] for k, v in profile.get("top_category_by_type", {}).items()]),
        "## 7. Préparation appliquée avant l'entraînement",
        table(["Étape", "Résultat"], [
            ["Lignes lues", num(quality["rows_raw"])],
            ["Vecteurs ambigus retirés (mêmes variables, labels différents)", num(quality["ambiguous_feature_rows_removed"])],
            ["Doublons retirés au sein d'une paire d'hôtes", num(quality["within_group_duplicates_removed"])],
            ["Lignes conservées", num(quality["rows_clean"])],
            ["Paires d'hôtes (groupes de séparation)", num(quality["groups"])],
            ["Encodage", "One-hot de proto, service, conn_state ; catégorie inconnue acceptée à l'inférence"],
            ["Découpage", "Par paires d'hôtes 60/20/20, puis purge des vecteurs identiques entre partitions"],
        ]),
        f"Limite : {quality['limitation']}",
    ]
    ports = profile.get("industrial_ports")
    if ports:
        parts += ["## 8. Protocoles industriels présents",
            table(["Protocole (port de destination)", "Flux"], [[k, num(v)] for k, v in ports.items()]),
            "Les scénarios sur protocoles industriels de la cartographie (document 07 : S3, S7) ne sont évaluables que si ces flux existent en nombre suffisant."]
    return "\n\n".join(parts) + "\n"


def risk_coverage(detection):
    """One row per risk of docs/07: which corpus types exercise it and what the test shows."""
    rows, unproven = [], []
    for risk, (title, level) in RISKS.items():
        types = [k for k, v in CORPUS_THREATS.items() if v[3] == risk]
        evidence, proven = [], False
        for kind in types:
            v = detection.get(kind)
            if not v:
                evidence.append(f"{kind} : absent du test")
                continue
            proven |= v["support"] >= MIN_SUPPORT
            evidence.append(f"{kind} : {num(v['alerts'])}/{num(v['support'])} ({pct(v['alert_rate'])})" + ("" if v["support"] >= MIN_SUPPORT else ", effectif insuffisant"))
        rows.append([f"{risk} {title}", level, " ; ".join(evidence) or "Aucun équivalent dans le corpus"])
        if level.endswith("élevé") and not proven:
            unproven.append(risk)
    return rows, unproven


def evaluation_markdown(report):
    t = report["test"]
    (tn, fp), (fn, tp) = t["confusion_matrix"]
    selected = report["selected_model"]
    rows = []
    for m in report["models"]:
        v = m["validation"]
        rows.append([f"**{m['name']}**" if m["name"] == selected else m["name"], pct(v["precision"]), pct(v["recall"]), dec(v["f1"]),
            pct(v["false_positive_rate"]), dec(v["roc_auc"]), dec(v["pr_auc"]), dec(m["threshold"], 2),
            dec(m["training_seconds"], 1), dec(m.get("batch_inference_us_per_flow", 0), 1), "oui" if m["validation_fpr_target_met"] else "non"])
    met = [m["name"] for m in report["models"] if m["validation_fpr_target_met"]]
    attacks = [(k, v) for k, v in t["attack_detection"].items() if k != "normal"]
    normal = t["attack_detection"].get("normal")
    importance = sorted(report["feature_importance"].items(), key=lambda kv: kv[1], reverse=True)
    validation_fpr = next(m for m in report["models"] if m["name"] == selected)["validation"]["false_positive_rate"]
    normal_validation = report["split"]["partitions"]["validation"]
    gap = (f"Écart validation/test : FPR {pct(validation_fpr)} sur validation contre {pct(t['false_positive_rate'])} sur test. "
        f"La validation ({num(normal_validation['normal'])} flux normaux, {num(normal_validation['groups'])} paires d'hôtes) ne représente pas le trafic normal "
        "des hôtes du test ; le seuil n'a pas été réajusté sur test.") if t["false_positive_rate"] > validation_fpr + .05 else ""
    saturated = ("PR-AUC proche de 1 sur validation : les baisses sont faibles et l'ordre est indicatif." if importance and importance[0][1] < .02 else "")
    coverage, unproven = risk_coverage(t["attack_detection"])
    unknown = ("non répertorié", [], "—", "—")
    parts = [
        f"# Rapport d'évaluation : exécution `{report['run_id'][:12]}`",
        f"Généré automatiquement · {report['completed_at'][:10]} · corpus `{report['dataset']['source_filename']}` (SHA-256 `{report['dataset']['sha256'][:16]}…`) · graine {report['seed']}",
        "## 1. Protocole",
        f"- Découpage : {report['split']['method']}.",
        table(["Partition", "Flux", "Paires d'hôtes", "Attaques", "Normaux"], [[k, num(v["rows"]), num(v["groups"]), num(v["attacks"]), num(v["normal"])] for k, v in report["split"]["partitions"].items()]),
        "- Prétraitement ajusté sur train uniquement, identique pour tous les modèles (log1p, one-hot ; standardisation pour la régression logistique).",
        f"- Règle de sélection : {report['selection_rule']}",
        "## 2. Comparaison des modèles (validation)",
        table(["Modèle", "Précision", "Rappel", "F1", "FPR", "ROC-AUC", "PR-AUC", "Seuil", "Entraînement (s)", "Inférence (µs/flux)", "FPR ≤ 5 %"], rows),
        (f"Cible FPR ≤ 5 % atteinte sur validation par : {', '.join(met)}. " if met else "Aucun modèle n'atteint la cible FPR ≤ 5 % sur validation : la règle retient le FPR le plus bas. ") +
            f"Modèle retenu : **{selected}**, seuil {dec(report['threshold'], 2)}. L'inférence est mesurée en lot sur la validation, sur cette machine.",
        "## 3. Résultats sur test (modèle retenu uniquement)",
        table(["Accuracy", "Précision", "Rappel", "F1", "ROC-AUC", "PR-AUC", "FPR"],
            [[pct(t["accuracy"]), pct(t["precision"]), pct(t["recall"]), dec(t["f1"]), dec(t["roc_auc"]), dec(t["pr_auc"]), pct(t["false_positive_rate"])]]),
        table(["Réel ↓ / prédit →", "Normal", "Attaque"], [["Normal", num(tn), f"{num(fp)} (faux positifs)"], ["Attaque", f"{num(fn)} (faux négatifs)", num(tp)]]),
        f"Le modèle a détecté {pct(t['recall'])} des attaques du test ({num(tp)} sur {num(tp + fn)}) ; {num(fn)} attaques ont été manquées. "
            f"{num(fp)} flux normaux sur {num(tn + fp)} ont déclenché une alerte ({pct(t['false_positive_rate'])}).",
        gap,
        "## 4. Détection par type d'attaque (test)",
        table(["Type", "Menace OT", "ATT&CK for ICS", "Risque", "Effectif", "Détectées", "Manquées", "Taux de détection"],
            [[k, CORPUS_THREATS.get(k, unknown)[0], ", ".join(CORPUS_THREATS.get(k, unknown)[1]) or "—", CORPUS_THREATS.get(k, unknown)[3],
                num(v["support"]), num(v["alerts"]), num(v["support"] - v["alerts"]), pct(v["alert_rate"])] for k, v in attacks]),
        f"Trafic normal : {num(normal['alerts'])} alertes sur {num(normal['support'])} flux." if normal else "",
        "Les types sont ceux du corpus : le modèle est binaire et ne prédit pas la catégorie. La correspondance avec les menaces vient de la cartographie (document 07, section 9) ; elle décrit le corpus, pas une technique attribuée à une alerte.",
        "## 5. Couverture des risques de la cartographie (document 07)",
        table(["Risque", "Niveau initial", "Preuve sur test"], coverage),
        f"Risques élevés sans preuve de détection sur test (aucun type avec au moins {MIN_SUPPORT} flux) : {', '.join(unproven)}." if unproven else "Chaque risque élevé est couvert par au moins un type d'attaque évalué sur test.",
        "## 6. Variables les plus influentes",
        f"Méthode : {report.get('feature_importance_method', 'importance du modèle')}.",
        table(["Variable", "Importance"], [[k, dec(v, 4)] for k, v in importance]),
        saturated,
        "## 7. Limites",
        "\n".join(f"- {item}" for item in report["limitations"]),
        "## 8. Traçabilité",
        table(["Élément", "Valeur"], [["Modèle (SHA-256)", f"`{report['model_sha256']}`"],
            ["Candidats conservés", ", ".join(f"`{m['artifact']}`" for m in report["models"] if "artifact" in m) or "aucun"],
            ["Commit de base", f"`{report['git_base_commit']}`"],
            ["Python", report["python"]], ["Dépendances", ", ".join(f"{k} {v}" for k, v in report["dependencies"].items())],
            ["Rechargement : décisions identiques", "oui" if report["reload_predictions_identical"] else "non"],
            ["Inférence unitaire p95", f"{dec(report['inference_p95_ms'], 1)} ms"]]),
    ]
    return "\n\n".join(p for p in parts if p) + "\n"
