# Projet 6 · Validation et guide du prototype

OT Sentinel étudie les menaces d'une ligne de remplissage fictive. Deux expériences évaluent la détection binaire sur des flux de laboratoire. Le rejeu OT utilise des enregistrements tabulaires produits hors ligne et une règle d'observation des conduits.

## Livrables

1. [Cartographie OT](07-cartographie-des-menaces.md) avec zones, actifs, matrice des flux et risques.
2. [Pipeline du modèle](../otids/ml.py), [provenance du corpus](../evidence/dataset-source.json), [dictionnaire des données](../week%201/06-modele-donnees-et-ml-v0.1.pdf) et [dossier de validation local](../evidence/validation/).
3. [Rapport de bonnes pratiques](08-bonnes-pratiques-securisation.md), avec mesures, responsables proposés et vérifications de laboratoire.

## Protocole et résultats

Le CSV ToN_IoT est validé à l'import. Le découpage réserve des groupes de paires d'hôtes pour le diagnostic et le test rétrospectif. On conserve ces lignes pour l'évaluation, y compris les doublons et les observations aux labels contradictoires. On écarte de l'entraînement ses vecteurs communs avec les réserves. Le nettoyage dépendant des labels est limité aux données d'entraînement de chaque pli. Trois plis groupés servent à comparer les quatre modèles et choisir le seuil sous une contrainte de 5 % de faux positifs sur chaque pli. L'export fige le modèle, le prétraitement et le seuil.

Pour l'expérience OT, la graine de développement est 21817 et le regroupement se fait par session. Le modèle de flux est entraîné sur le trafic normal et les écarts S1/S2 observables dans les métadonnées. La règle traite séparément les écarts de conduite à partir de la source, de la destination et de l'opération observées par le simulateur. Les labels de vérité terrain servent uniquement à l'évaluation. Le modèle figé est évalué sur 12 sessions, avec la graine 69031, une cadence variable et quelques observations légitimes incomplètes. Ces sessions et leur profil sont séparés du développement. La graine 19067 correspond à la première épreuve, qui teste le transfert direct du modèle ToN_IoT.

| Évaluation | Effectif | Faux positifs | Rappel | Portée |
| --- | ---: | ---: | ---: | --- |
| ToN_IoT rétrospectif, forêt aléatoire | 24 245 | 103/7 666, soit 1,34 % | 99,72 % | Toutes les paires de test sont réservées, mais tous les flux partagent au moins un hôte avec le train |
| Transfert direct ToN_IoT vers la simulation OT | 1 680 | 1 200/1 200, soit 100 % | 95 % | Faible transfert vers ce trafic normal de PLC |
| Modèle entraîné sur des sessions OT distinctes | 1 680 | 24/1 200, soit 2 % | 50 % | Détecte les 240 cas S1/S2, sans détecter les écarts S3/S7 |
| Règle d'observation des conduits | 1 680 | 0/1 200 | 75 % | Détecte les cas S1, S3 et S7 de ce scénario. Le trafic volumineux S2 suit un conduit autorisé. |
| Modèle OT et règle combinés | 1 680 | 24/1 200, soit 2 % | 480/480, soit 100 % | Résultat sur les quatre scénarios synthétiques et leur distribution fixée |

Le résultat ToN_IoT historique de 38,2 % de faux positifs dépendait d'un autre découpage et d'une autre population de test. Dans la nouvelle partition ToN_IoT, le modèle détecte 14 exemples de rançongiciel sur 25 et effectue zéro détection sur cinq exemples de porte dérobée. Ces effectifs ne permettent pas de conclure. Le protocole vérifie des scénarios de laboratoire et ne mesure pas la performance sur une installation industrielle. Le contexte source, destination et opération est simulé. Son extraction depuis des observations réseau reste à valider.

## Reproduire

Depuis la racine, installer Python 3.12 et les versions de [requirements.txt](../requirements.txt). Sous Windows, `run.ps1` prépare aussi l'environnement. Sous Linux, utiliser un Python avec le module `venv` et pip.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Get-FileHash -Algorithm SHA256 data/raw/train_test_network.csv
$env:OMP_NUM_THREADS = '2'
.\.venv\Scripts\python.exe scripts/train_model.py
.\.venv\Scripts\python.exe scripts/evaluate_simulation.py --attach
.\.venv\Scripts\python.exe scripts/train_simulation.py
.\.venv\Scripts\python.exe scripts/evaluate_simulation.py --model artifacts/ot_model --output artifacts/ot_model/prospective --profile holdout --attach
.\.venv\Scripts\python.exe -m pytest -q --basetemp=.runtime/tests-validation
.\.venv\Scripts\python.exe scripts/verify_demo.py
```

Télécharger `train_test_network.csv` depuis le lien UNSW référencé dans [dataset-source.json](../evidence/dataset-source.json) avant d'exécuter `Get-FileHash` et `train_model.py`. Le SHA-256 attendu est `26ddc513552de36de6428b2e578efaed2b57504c716dfba847cc0109a64e1974`. Les trois scripts de simulation et de démonstration peuvent fonctionner sans redistribuer le CSV ToN_IoT.

Sous Linux, utiliser `python3 -m venv .venv` puis `.venv/bin/python` pour les commandes Python ci-dessus. Vérifier le fichier source avec `sha256sum data/raw/train_test_network.csv`. Le serveur se lance comme suit.

```bash
OTIDS_HANDOFF_DIR=artifacts/ot_model OTIDS_STATE_DIR=.runtime/demo-ot \
  .venv/bin/python -m uvicorn otids.app:create_app --factory --host 127.0.0.1 --port 8766
```

Les artefacts reconstruits sont écrits dans `artifacts/ids_model/` et `artifacts/ot_model/`. Conserver ensemble le modèle, `report.json`, le rejeu et les rapports. Les journaux de démonstration vont dans `evidence/runs/validation/`. Pour reconstituer le dossier de preuves, lancer `scripts/verify_demo.py --output evidence/validation/demo`, puis `scripts/package_validation.py` avec le même interpréteur.

## Guide de démonstration et de triage

1. Préparer le modèle simulé. Sous Windows, choisir l'export et un état dédié avec `$env:OTIDS_HANDOFF_DIR = 'artifacts/ot_model'`, puis lancer `./run-personne3.ps1`. Ouvrir [le tableau de bord](http://127.0.0.1:8766).
2. Dans **Évaluation des modèles**, importer l'export local, consulter les deux volets de l'évaluation puis activer le candidat explicitement. Un échec d'intégrité ou l'absence de modèle laisse l'inférence indisponible.
3. Dans **Vue d'ensemble**, choisir **Cellule OT simulée**, puis indiquer le nombre de **flux normaux** et de **flux d'attaque** à rejouer (par exemple 100 et 40). Mettre 0 flux d'attaque permet d'isoler les fausses alertes. La cadence sélectionnée est une cible de rejeu.
4. Dans **Centre d'alertes**, filtrer par exemple sur **Écart de conduit**. Lire l'actif de destination, l'heure UTC, la catégorie observée, le score du modèle et la vérité terrain du rejeu. La gravité est inconnue lorsqu'aucun actif n'a été identifié. La décision finale relève de l'analyste.
5. Qualifier une alerte et saisir le motif. Comparer le résultat avec le journal et exporter les alertes filtrées. Après un redémarrage, le modèle actif et le triage sont restaurés depuis l'état local.
6. Si le tableau de bord est indisponible, vérifier l'état du service local et consulter le journal. En cas de stockage indisponible, le service signale l'échec et ne confirme pas une écriture. En situation réelle, le responsable OT décide de la conduite à tenir selon la procédure de site.

## Validation du cahier des charges local

| Critère | Preuve ou écart |
| --- | --- |
| Livrables de l'enseignante | Cartographie, deux expériences de détection sur données de laboratoire, rapport de sécurisation |
| Évaluation | Modèle figé, groupes séparés, vérification du SHA-256, résultats par classe et scénario, cas absents ou trop rares explicites |
| Démonstration hors ligne | Rejeu nominal et mixte, modèle et règle identifiables, triage, filtre, export et redémarrage |
| Latence | p95 HTTP de 76,6 ms sous Windows et 105,7 ms sous Ubuntu 24.04 dans WSL, pour 40 inférences unitaires par environnement avec écriture. Cible de 500 ms. Le rejeu nominal a produit 2 alertes sur 100 flux et le rejeu mixte 42 alertes sur 140 flux. |
| Échecs contrôlés | Rejet d'un schéma incompatible, échec de stockage explicite, repli sans modèle valide, nouvelle tentative après un échec de démarrage de job ou de remise de modèle |
| Cadre de démonstration | Compte local unique, audit attribué à `session-locale`, interface HTTP sur boucle locale. RBAC partagé, MFA, déploiement segmenté et collecte réelle sont des objectifs de déploiement. |
| Écarts de revue | La quarantaine persistante, la mise en tampon, le regroupement des alertes, l'alarme de dérive et la réconciliation d'horloges restent des propositions du cadrage initial. Les flux de démonstration sont ordonnés par leur horloge simulée et l'interface affiche les heures en UTC. |
| Ressources et planning | Ordinateur local, Python, SQLite, corpus public et simulation tabulaire. Aucun équipement industriel supplémentaire ni service cloud requis. Voir le journal d'avancement du README. |
| Usabilité | Parcours de triage et d'export exercé en laboratoire. Un essai avec un opérateur industriel reste à programmer pour un pilote sur site. |

Le dossier de preuves daté du 2 novembre reste disponible pour l'historique. Les nouvelles preuves portent les empreintes des exécutions corrigées.
