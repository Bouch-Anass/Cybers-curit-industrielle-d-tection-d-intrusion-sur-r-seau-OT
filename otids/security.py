"""Personne 3: expose implemented controls separately from industrial design proposals."""
from .common import now

CONTROLS = [
    {"id": "P3-01", "name": "Accès au laboratoire", "status": "implemented", "detail": "Clients et Host limités à la boucle locale ; aucune authentification utilisateur.", "evidence": "test_loopback_and_csrf_boundary"},
    {"id": "P3-02", "name": "Protection des écritures navigateur", "status": "implemented", "detail": "Origine vérifiée et en-tête local requis ; aucun droit CORS accordé.", "evidence": "test_loopback_and_csrf_boundary"},
    {"id": "P3-03", "name": "Validation des flux", "status": "implemented", "detail": "Schéma strict, compteurs positifs, ports valides, champs inconnus rejetés, lots bornés.", "evidence": "test_flow_rejects_invalid_values"},
    {"id": "P3-04", "name": "Intégrité et activation du modèle", "status": "implemented", "detail": "Empreinte, schéma et contrat vérifiés ; import distinct de l'activation. SHA-256 ne remplace pas une signature.", "evidence": "tests/test_personne3.py"},
    {"id": "P3-05", "name": "Audit et qualification humaine", "status": "implemented", "detail": "Transitions horodatées, version de l'alerte contrôlée ; audit protégé contre modification par l'application. Acteur unique session-locale.", "evidence": "test_end_to_end_training_replay_triage_and_restart"},
    {"id": "P3-06", "name": "Identités, rôles et MFA", "status": "planned", "detail": "À mettre en œuvre avant un usage partagé ; le prototype ne simule pas une authentification réelle.", "evidence": "docs/08-bonnes-pratiques-securisation.md"},
    {"id": "P3-07", "name": "Pare-feu, DMZ et ACL industrielles", "status": "design", "detail": "Architecture de référence de Personne 1. Aucun pare-feu ni équipement industriel réel n'est configuré par l'application.", "evidence": "docs/07-cartographie-des-menaces.md"},
    {"id": "P3-08", "name": "Collecteur passif industriel", "status": "planned", "detail": "Le rejeu CSV est disponible. SPAN/Zeek et extraction de caractéristiques sur trafic réel restent à valider.", "evidence": "livrables/personne-3/README.md"},
]

THREATS = [
    {"threat": "Reconnaissance / scan (R01)", "detect": "Score binaire sur flux ; label scanning uniquement comme vérité terrain.", "reduce": "ACL entre zones, fermeture des services inutiles, revue des nouvelles communications.", "status": "Conception industrielle ; score et alertes implémentés"},
    {"threat": "Déni de service (R02)", "detect": "Anomalies de volumes/paquets ; alertes du modèle avec faux positifs possibles.", "reduce": "Segmentation, filtrage et limitation de débit validés avec les exploitants OT.", "status": "Conception industrielle ; aucun blocage automatique"},
    {"threat": "Commande PLC non autorisée (R03)", "detect": "Le rejeu OT fournit un contexte source, destination et opération à la règle de conduit.", "reduce": "Refus par défaut, autorisation des seuls conduits nécessaires vers les PLC.", "status": "Règle évaluée sur des enregistrements simulés ; inspection réseau à valider"},
    {"threat": "Compte HMI / accès distant volé (R06)", "detect": "Journaux d'authentification nécessaires ; le score de flux ne prouve pas un vol de compte.", "reduce": "Comptes nominatifs, moindre privilège, bastion, MFA sur accès distant compatible.", "status": "Proposé ; aucune authentification multi-utilisateur"},
    {"threat": "Malware / rançongiciel (R04)", "detect": "Surveillance hôte et réseau complémentaire ; effectif ToN_IoT insuffisant et scénario hors de la simulation OT.", "reduce": "Isolation des zones, liste d'applications autorisées, sauvegardes et restauration testée.", "status": "Proposé ; couverture de détection non démontrée"},
]


def posture(model=None):
    return {"generated_at": now(), "mode": "Laboratoire local : rejeu de fichiers uniquement",
        "network_status": "Non mesuré : aucune collecte d'un réseau industriel réel",
        "authentication": "Session locale unique, sans identité utilisateur vérifiée",
        "plc_actions": "Aucune : l'IDS observe et alerte ; il ne commande ni ne bloque le PLC",
        "controls": CONTROLS, "threats": THREATS,
        "model": {"id": model["run_id"], "name": model["selected_model"], "threshold": model["threshold"],
            "test_fpr": model["test"]["false_positive_rate"], "fpr_target_met_on_test": model["test"]["false_positive_rate"] <= .05,
            "test_scope": model.get("test_scope", "Test historique"), "prospective": model.get("prospective"),
            "handoff": model.get("integration_verification")} if model else None}
