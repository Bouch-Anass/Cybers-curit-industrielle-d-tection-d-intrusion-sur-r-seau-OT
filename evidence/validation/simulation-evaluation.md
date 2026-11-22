# Rapport d'évaluation : exécution `72af5e7fc5aa`

Généré automatiquement · 2026-11-22 · corpus `simulation-development.csv` (SHA-256 `ef80fa8e79d907b0…`) · graine 42

## 1. Protocole

- Découpage : Sessions simulées (60/20/20 des groupes). Validation de diagnostic et test interne conservés intacts. Les chevauchements de vecteurs sont retirés de l'entraînement.

| Partition | Flux | Paires d'hôtes | Attaques | Normaux |
|---|---|---|---|---|
| train | 4 320 | 36 | 720 | 3 600 |
| validation | 1 440 | 12 | 240 | 1 200 |
| test | 1 440 | 12 | 240 | 1 200 |

- Prétraitement et nettoyage ajustés sur l'entraînement de chaque pli (log1p, one-hot et standardisation pour la régression logistique).

- Règle de sélection : Sur trois plis groupés : FPR ≤ 5 % sur chaque pli, puis rappel moyen et F1 maximaux. Sinon, minimiser le pire FPR.

- Hôtes : 0 / 72 hôtes de test partagés. 0 flux de test avec au moins un hôte vu à l'entraînement.

## 2. Comparaison des modèles (validation groupée)

| Modèle | Précision | Rappel | F1 | FPR | ROC-AUC | PR-AUC | Seuil | Entraînement (s) | Inférence (µs/flux) | FPR ≤ 5 % |
|---|---|---|---|---|---|---|---|---|---|---|
| Régression logistique | 100,0 % | 100,0 % | 1,000 | 0,0 % | 1,000 | 1,000 | 0,87 | 0,1 | 4,1 | oui |
| Arbre de référence | 98,8 % | 100,0 % | 0,994 | 0,2 % | 1,000 | 1,000 | 0,90 | 0,1 | 3,0 | oui |
| Forêt aléatoire | 100,0 % | 100,0 % | 1,000 | 0,0 % | 1,000 | 1,000 | 0,95 | 0,9 | 30,0 | oui |
| **Gradient boosting** | 100,0 % | 100,0 % | 1,000 | 0,0 % | 1,000 | 1,000 | 0,99 | 2,0 | 11,3 | oui |

Cible FPR ≤ 5 % atteinte sur chaque pli par Régression logistique, Arbre de référence, Forêt aléatoire, Gradient boosting. Modèle retenu : **Gradient boosting**, seuil 0,995. L'inférence en lot est mesurée sur la validation de diagnostic.

| Modèle | FPR par pli | Rappel par pli |
|---|---|---|
| Régression logistique | 0,0 % / 0,0 % / 0,0 % | 100,0 % / 100,0 % / 100,0 % |
| Arbre de référence | 0,5 % / 0,1 % / 0,2 % | 100,0 % / 100,0 % / 100,0 % |
| Forêt aléatoire | 0,0 % / 0,0 % / 0,0 % | 100,0 % / 100,0 % / 100,0 % |
| Gradient boosting | 0,0 % / 0,0 % / 0,0 % | 100,0 % / 100,0 % / 100,0 % |

## 3. Résultats du modèle retenu (Simulation OT de développement)

| Accuracy | Précision | Rappel | F1 | ROC-AUC | PR-AUC | FPR |
|---|---|---|---|---|---|---|
| 100,0 % | 100,0 % | 100,0 % | 1,000 | 1,000 | 1,000 | 0,0 % |

| Réel ↓ / prédit → | Normal | Attaque |
|---|---|---|
| Normal | 1 200 | 0 (faux positifs) |
| Attaque | 0 (faux négatifs) | 240 |

Le modèle a détecté 100,0 % des attaques du test (240 sur 240) ; 0 attaques ont été manquées. 0 flux normaux sur 1 200 ont déclenché une alerte (0,0 %).

## 4. Détection par type d'attaque (test)

| Type | Menace OT | ATT&CK for ICS | Risque | Effectif | Détectées | Manquées | Taux de détection | État |
|---|---|---|---|---|---|---|---|---|
| S1 | non répertorié | — | — | 120 | 120 | 0 | 100,0 % | Évalué |
| S2 | non répertorié | — | — | 120 | 120 | 0 | 100,0 % | Évalué |

Trafic normal : 0 alertes sur 1 200 flux.

Les types sont ceux du corpus : le modèle est binaire et ne prédit pas la catégorie. La correspondance avec les menaces vient de la cartographie (document 07, section 9) ; elle décrit le corpus, pas une technique attribuée à une alerte.

## 5. Couverture des risques de la cartographie (document 07)

| Risque | Niveau initial | Résultat sur le type de corpus associé |
|---|---|---|
| R03 Commande Modbus non autorisée | 9 élevé | Aucun équivalent dans le corpus |
| R04 Rançongiciel propagé depuis l'IT | 9 élevé | ransomware : absent du test |
| R06 Abus de l'accès distant | 9 élevé | password : absent du test |
| R02 Déni de service sur la supervision | 6 moyen | dos : absent du test ; ddos : absent du test |
| R05 Interception supervision ↔ automate | 6 moyen | mitm : absent du test |
| R09 Application web de la DMZ exploitée | 6 moyen | injection : absent du test ; xss : absent du test ; backdoor : absent du test |
| R10 Support amovible infecté | 6 moyen | Aucun équivalent dans le corpus |
| R07 Neutralisation du SIS | 4 moyen | Aucun équivalent dans le corpus |
| R08 Vol de données d'exploitation | 4 moyen | Aucun équivalent dans le corpus |
| R01 Reconnaissance depuis un poste transitoire | 3 faible | scanning : absent du test |

Risques élevés sans détection observée sur un type associé avec au moins 30 flux : R03, R04, R06.

Les types associés sont des rapprochements documentaires. La preuve d'un scénario OT exige sa propre observation.

## 6. Variables les plus influentes

Méthode : Permutation sur la validation de diagnostic (≤ 5 000 flux, 5 répétitions) : baisse moyenne de la précision moyenne (AP).

| Variable | Importance |
|---|---|
| dst_bytes | 0,3907 |
| src_pkts | 0,2096 |
| duration | 0,0000 |
| missed_bytes | 0,0000 |
| dst_ip_bytes | 0,0000 |
| dst_port | 0,0000 |
| proto | 0,0000 |
| service | 0,0000 |
| conn_state | 0,0000 |
| dst_pkts | -0,0000 |
| src_bytes | -0,0000 |
| src_ip_bytes | -0,0000 |

AP de diagnostic proche de 1. L'importance par permutation dépend de cet échantillon.

## 7. Limites

- Simulation OT tabulaire. Les classes d'entraînement représentent les anomalies observables dans les flux.
- La décision ML ne couvre pas à elle seule les écarts d'autorisation ; ceux-ci requièrent un contexte d'observation.
- Classification binaire uniquement ; la catégorie d'attaque du corpus n'est jamais une prédiction.
- Score non calibré ; les explications par remplacement de variable ne prouvent pas une causalité.

## 8. Traçabilité

| Élément | Valeur |
|---|---|
| Modèle (SHA-256) | `82c614bb434f548bd358cdf0f8d225499834dc116cf2e3038665eba871e3d94a` |
| Candidats conservés | `candidates/regression-logistique.joblib`, `candidates/arbre-de-reference.joblib`, `candidates/foret-aleatoire.joblib`, `candidates/gradient-boosting.joblib` |
| Commit de base | `12e11997b8bbf1cd285376c992ff085b6877b733` |
| Python | 3.12.14 |
| Dépendances | scikit-learn 1.9.1, pandas 3.0.6, numpy 2.5.4, joblib 1.6.0 |
| Rechargement : décisions identiques | oui |
| Inférence unitaire p95 | 8,9 ms |

## 9. Simulation indépendante sur le modèle figé

Évaluation prospective sur simulation tabulaire. Les règles lisent du contexte fourni par le simulateur. Aucune collecte réseau.

1 680 flux sur 12 sessions. Graine 69031. SHA-256 du jeu `004c983c469383de25d9001c3e2d56d757664d0496d33111e293a9b08112b23f`.

| Volet | FPR | Rappel | F1 |
|---|---|---|---|
| Modèle | 2,0 % | 50,0 % | 0,645 |
| Règle de conduit | 0,0 % | 75,0 % | 0,857 |
| Combinaison | 2,0 % | 100,0 % | 0,976 |

| Scénario | Flux | Alertes du modèle | Alertes de la règle | Alertes combinées |
|---|---|---|---|---|
| S1 | 120 | 120 | 120 | 120 |
| S2 | 120 | 120 | 0 | 120 |
| S3 | 120 | 0 | 120 | 120 |
| S7 | 120 | 0 | 120 | 120 |
| normal | 1 200 | 24 | 0 | 24 |
