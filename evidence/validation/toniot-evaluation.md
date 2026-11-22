# Rapport d'évaluation : exécution `9be5b9b06dce`

Généré automatiquement · 2026-11-22 · corpus `train_test_network.csv` (SHA-256 `26ddc513552de36d…`) · graine 42

## 1. Protocole

- Découpage : Paires d'hôtes bidirectionnelles (60/20/20 des groupes). Validation de diagnostic et test interne conservés intacts. Les chevauchements de vecteurs sont retirés de l'entraînement.

| Partition | Flux | Paires d'hôtes | Attaques | Normaux |
|---|---|---|---|---|
| train | 67 503 | 555 | 54 235 | 13 268 |
| validation | 34 339 | 201 | 27 047 | 7 292 |
| test | 24 245 | 201 | 16 579 | 7 666 |

- Prétraitement et nettoyage ajustés sur l'entraînement de chaque pli (log1p, one-hot et standardisation pour la régression logistique).

- Règle de sélection : Sur trois plis groupés : FPR ≤ 5 % sur chaque pli, puis rappel moyen et F1 maximaux. Sinon, minimiser le pire FPR.

- Hôtes : 59 / 203 hôtes de test partagés. 24 245 flux de test avec au moins un hôte vu à l'entraînement.

## 2. Comparaison des modèles (validation groupée)

| Modèle | Précision | Rappel | F1 | FPR | ROC-AUC | PR-AUC | Seuil | Entraînement (s) | Inférence (µs/flux) | FPR ≤ 5 % |
|---|---|---|---|---|---|---|---|---|---|---|
| Régression logistique | 99,7 % | 91,7 % | 0,955 | 0,7 % | 0,977 | 0,993 | 0,61 | 1,1 | 0,8 | oui |
| Arbre de référence | 99,0 % | 61,7 % | 0,760 | 1,9 % | 0,953 | 0,970 | 0,99 | 0,7 | 0,6 | oui |
| **Forêt aléatoire** | 99,8 % | 93,5 % | 0,965 | 0,6 % | 0,974 | 0,992 | 0,56 | 7,4 | 2,9 | oui |
| Gradient boosting | 99,3 % | 93,1 % | 0,961 | 1,8 % | 0,980 | 0,994 | 0,79 | 12,8 | 8,5 | oui |

Cible FPR ≤ 5 % atteinte sur chaque pli par Régression logistique, Arbre de référence, Forêt aléatoire, Gradient boosting. Modèle retenu : **Forêt aléatoire**, seuil 0,555. L'inférence en lot est mesurée sur la validation de diagnostic.

| Modèle | FPR par pli | Rappel par pli |
|---|---|---|
| Régression logistique | 0,4 % / 1,6 % / 0,2 % | 87,9 % / 96,1 % / 91,0 % |
| Arbre de référence | 4,5 % / 1,3 % / 0,2 % | 6,1 % / 88,9 % / 90,0 % |
| Forêt aléatoire | 0,6 % / 1,2 % / 0,1 % | 91,6 % / 92,2 % / 96,7 % |
| Gradient boosting | 4,9 % / 1,0 % / 0,1 % | 91,5 % / 92,2 % / 95,6 % |

## 3. Résultats du modèle retenu (ToN_IoT rétrospectif)

| Accuracy | Précision | Rappel | F1 | ROC-AUC | PR-AUC | FPR |
|---|---|---|---|---|---|---|
| 99,4 % | 99,4 % | 99,7 % | 0,996 | 0,999 | 1,000 | 1,3 % |

| Réel ↓ / prédit → | Normal | Attaque |
|---|---|---|
| Normal | 7 563 | 103 (faux positifs) |
| Attaque | 46 (faux négatifs) | 16 533 |

Le modèle a détecté 99,7 % des attaques du test (16 533 sur 16 579) ; 46 attaques ont été manquées. 103 flux normaux sur 7 666 ont déclenché une alerte (1,3 %).

## 4. Détection par type d'attaque (test)

| Type | Menace OT | ATT&CK for ICS | Risque | Effectif | Détectées | Manquées | Taux de détection | État |
|---|---|---|---|---|---|---|---|---|
| backdoor | Porte dérobée, canal de commande | T0869, T0885 | R09 | 5 | 0 | 5 | 0,0 % | Effectif < 30 · Aucune détection |
| ddos | Déni de service distribué | T0814 | R02 | 3 | 3 | 0 | 100,0 % | Effectif < 30 |
| dos | Déni de service | T0814 | R02 | 3 470 | 3 458 | 12 | 99,7 % | Évalué |
| injection | Exploitation d'une application web | T0819 | R09 | 1 700 | 1 698 | 2 | 99,9 % | Évalué |
| mitm | Interception | T0830 | R05 | 119 | 114 | 5 | 95,8 % | Évalué |
| password | Identifiants devinés pour l'accès distant | T0859 | R06 | 1 636 | 1 633 | 3 | 99,8 % | Évalué |
| ransomware | Rançongiciel | T0881, T0828 | R04 | 25 | 14 | 11 | 56,0 % | Effectif < 30 |
| scanning | Reconnaissance | T0846, T0840 | R01 | 4 620 | 4 620 | 0 | 100,0 % | Évalué |
| xss | Exploitation d'une application web | T0819 | R09 | 5 001 | 4 993 | 8 | 99,8 % | Évalué |

Trafic normal : 103 alertes sur 7 666 flux.

Les types sont ceux du corpus : le modèle est binaire et ne prédit pas la catégorie. La correspondance avec les menaces vient de la cartographie (document 07, section 9) ; elle décrit le corpus, pas une technique attribuée à une alerte.

## 5. Couverture des risques de la cartographie (document 07)

| Risque | Niveau initial | Résultat sur le type de corpus associé |
|---|---|---|
| R03 Commande Modbus non autorisée | 9 élevé | Aucun équivalent dans le corpus |
| R04 Rançongiciel propagé depuis l'IT | 9 élevé | ransomware : 14/25 (56,0 %), effectif insuffisant |
| R06 Abus de l'accès distant | 9 élevé | password : 1 633/1 636 (99,8 %) |
| R02 Déni de service sur la supervision | 6 moyen | dos : 3 458/3 470 (99,7 %) ; ddos : 3/3 (100,0 %), effectif insuffisant |
| R05 Interception supervision ↔ automate | 6 moyen | mitm : 114/119 (95,8 %) |
| R09 Application web de la DMZ exploitée | 6 moyen | injection : 1 698/1 700 (99,9 %) ; xss : 4 993/5 001 (99,8 %) ; backdoor : 0/5 (0,0 %), effectif insuffisant, aucune détection |
| R10 Support amovible infecté | 6 moyen | Aucun équivalent dans le corpus |
| R07 Neutralisation du SIS | 4 moyen | Aucun équivalent dans le corpus |
| R08 Vol de données d'exploitation | 4 moyen | Aucun équivalent dans le corpus |
| R01 Reconnaissance depuis un poste transitoire | 3 faible | scanning : 4 620/4 620 (100,0 %) |

Risques élevés sans détection observée sur un type associé avec au moins 30 flux : R03, R04.

Les types associés sont des rapprochements documentaires. La preuve d'un scénario OT exige sa propre observation.

## 6. Variables les plus influentes

Méthode : Permutation sur la validation de diagnostic (≤ 5 000 flux, 5 répétitions) : baisse moyenne de la précision moyenne (AP).

| Variable | Importance |
|---|---|
| proto | 0,0171 |
| dst_bytes | 0,0029 |
| dst_ip_bytes | 0,0025 |
| dst_port | 0,0016 |
| duration | 0,0007 |
| src_ip_bytes | 0,0005 |
| dst_pkts | 0,0004 |
| src_pkts | 0,0003 |
| conn_state | 0,0003 |
| service | 0,0002 |
| src_bytes | 0,0001 |
| missed_bytes | 0,0000 |

AP de diagnostic proche de 1. L'importance par permutation dépend de cet échantillon.

## 7. Limites

- Laboratoire IoT/IIoT. L'évaluation ToN_IoT est rétrospective.
- Absence d'horodatage dans le CSV : aucune validation temporelle ni mesure d'alertes par heure de trafic réel.
- Les paires d'hôtes sont disjointes ; les hôtes individuels peuvent se retrouver dans plusieurs partitions.
- Classification binaire uniquement ; la catégorie d'attaque du corpus n'est jamais une prédiction.
- Score non calibré ; les explications par remplacement de variable ne prouvent pas une causalité.

## 8. Traçabilité

| Élément | Valeur |
|---|---|
| Modèle (SHA-256) | `167a881d7c264441d1a6a50e2f5afb00659eb4ce0d1698b899c89a149d7fcfca` |
| Candidats conservés | `candidates/regression-logistique.joblib`, `candidates/arbre-de-reference.joblib`, `candidates/foret-aleatoire.joblib`, `candidates/gradient-boosting.joblib` |
| Commit de base | `12e11997b8bbf1cd285376c992ff085b6877b733` |
| Python | 3.12.14 |
| Dépendances | scikit-learn 1.9.1, pandas 3.0.6, numpy 2.5.4, joblib 1.6.0 |
| Rechargement : décisions identiques | oui |
| Inférence unitaire p95 | 31,3 ms |

## 9. Simulation indépendante sur le modèle figé

Évaluation prospective sur simulation tabulaire. Les règles lisent du contexte fourni par le simulateur. Aucune collecte réseau.

1 680 flux sur 12 sessions. Graine 19067. SHA-256 du jeu `895912055e13801e62323673865a8426d96b4248107ab75320645dda65a40599`.

| Volet | FPR | Rappel | F1 |
|---|---|---|---|
| Modèle | 100,0 % | 95,0 % | 0,427 |
| Règle de conduit | 0,0 % | 75,0 % | 0,857 |
| Combinaison | 100,0 % | 99,0 % | 0,441 |

| Scénario | Flux | Alertes du modèle | Alertes de la règle | Alertes combinées |
|---|---|---|---|---|
| S1 | 120 | 101 | 120 | 120 |
| S2 | 120 | 115 | 0 | 115 |
| S3 | 120 | 120 | 120 | 120 |
| S7 | 120 | 120 | 120 | 120 |
| normal | 1 200 | 1 200 | 0 | 1 200 |
