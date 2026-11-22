# Cybersécurité industrielle : détection d'intrusions sur un réseau OT

Projet de conception et d'évaluation d'un système de détection d'intrusions (IDS) pour un environnement industriel OT simulé. L'objectif est de transformer des traces réseau en caractéristiques, de détecter les comportements suspects avec un modèle de machine learning et de présenter des alertes interprétables.

Ce README sert de point d'entrée et de suivi vivant du projet. Il est mis à jour à chaque étape avec les livrables, les décisions et les résultats effectivement disponibles.

## État actuel

**Dernière mise à jour · 22 novembre 2026**

| Élément | Situation |
| --- | --- |
| Étape actuelle | Prototype local, évaluation rétrospective ToN_IoT et validation indépendante sur une cellule OT simulée |
| Livrables disponibles | Application, API, pipeline ML, tests, captures et enregistrements d'exécution ; cartographie des menaces et bonnes pratiques de sécurisation |
| Implémentation | Python / scikit-learn / FastAPI, interface web en français, SQLite local |
| Données et modèles | CSV ToN_IoT officiel et modèle entraîné disponibles localement ; fichiers volumineux exclus de Git |
| Résultats expérimentaux | ToN_IoT rétrospectif : FPR 1,3 %. Transfert direct à la simulation OT : FPR 100 %. Détection combinée avec un modèle entraîné sur la simulation OT : FPR 2,0 % et rappel 100 % sur 1 680 flux simulés. |
| Prochaine étape | Revue du dossier de validation et des limites de la simulation |

La présence d'un document indique qu'il est disponible pour revue ; elle ne signifie pas que ses propositions ont été validées ou implémentées.

## Objectifs et périmètre

- Décrire une architecture OT/IT, ses actifs, ses flux et ses menaces.
- Documenter un corpus public ou généré dans un laboratoire isolé : provenance, licence, classes et limites.
- Construire un pipeline reproductible de préparation, d'entraînement et d'évaluation.
- Comparer un modèle de référence à au moins un modèle candidat.
- Évaluer le rappel, la précision, le F1, la PR-AUC, le taux de faux positifs et la matrice de confusion.
- Présenter des alertes avec score, gravité, contexte et justification, puis documenter leur triage.

Le prototype prévu est défensif et passif. Les essais portent sur des données publiques ou un laboratoire autorisé et isolé. Le périmètre exclut le déploiement sur une installation industrielle en production et le blocage automatique des communications OT.

## Documentation : semaine 1

Lire les documents dans l'ordre suivant pour passer du besoin à la conception.

| Document | Contenu |
| --- | --- |
| [01 - Cadrage](week%201/01-cadrage.pdf) | Contexte, objectifs, périmètre, livrables, risques et critères de réussite |
| [02 - Besoins et scénarios](week%201/02-besoins-et-scenarios.pdf) | Exigences fonctionnelles et non fonctionnelles, scénarios nominaux, attaques simulées et cas dégradés |
| [03 - Étude OT/IT et IDS](week%201/03-etude-ot-it-ids.pdf) | Environnements industriels, protocoles, menaces, méthodes de détection et choix des données |
| [04 - Normes et conformité](week%201/04-normes-et-conformite.pdf) | Référentiels étudiés, cadre marocain, mesures de sécurité et traçabilité documentaire |
| [05 - Architecture v0.1](week%201/05-architecture-v0.1.pdf) | Composants, interfaces, API proposée, déploiement logique et tests envisagés |
| [06 - Modèle de données et ML v0.1](week%201/06-modele-donnees-et-ml-v0.1.pdf) | Modèle conceptuel, dictionnaire de données, gouvernance des artefacts et prévention des fuites train/test |

## Documentation : menaces et sécurisation

| Document | Contenu |
| --- | --- |
| [07 - Cartographie des menaces](docs/07-cartographie-des-menaces.md) | Architecture de référence (zones et conduits), inventaire des actifs, matrice des flux autorisés, 10 scénarios d'attaque, registre des risques, correspondance ATT&CK for ICS v20, couverture du corpus ToN_IoT et angles morts de la détection par flux |
| [08 - Bonnes pratiques de sécurisation](docs/08-bonnes-pratiques-securisation.md) | Mesures de défense en profondeur par couche, rattachées aux risques et à l'IEC 62443, réponse aux incidents et feuille de route |
| [09 - Validation et guide](docs/09-validation-et-guide.md) | Protocole, reproduction Windows/Linux, guide de triage, critères, résultats et limites |

## Personne 3 : sécurisation, intégration et démonstration

Le [dossier Personne 3](livrables/personne-3/README.md) relie les menaces aux protections et précise ce qui est implémenté, proposé ou à réaliser. L'interface contient une vue **Sécurité & intégration** et un import contrôlé de l'export local de Personne 2, suivi d'une activation explicite. Le prétraitement et le seuil ne sont pas modifiés.

Le lancement `./run-personne3.ps1` ouvre un état de démonstration séparé à [http://127.0.0.1:8766](http://127.0.0.1:8766). Les [captures de novembre 2026](livrables/personne-3/preuves/) décrivent l'exécution historique avec le gradient boosting. Le [guide de validation](docs/09-validation-et-guide.md) décrit la nouvelle démonstration.

## Lancer le prototype

Sur cette machine, depuis le dossier du projet :

```powershell
.\run.ps1
```

Ouvrir [OT Sentinel](http://127.0.0.1:8765). Le script utilise `.venv/` et crée cet environnement s'il est absent (Python 3.12+ requis). Pour installer manuellement les dépendances :

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Sur une autre machine, télécharger `train_test_network.csv` via la [page officielle UNSW](https://research.unsw.edu.au/projects/toniot-datasets), puis le placer dans `data/raw/`. La provenance, l'empreinte et les références sont conservées dans [dataset-source.json](evidence/dataset-source.json). Les données brutes ne sont pas redistribuées dans Git.

Dans l'interface : **Données & entraînement → Importer → Entraîner → Évaluation des modèles → Activer → Vue d'ensemble → Rejouer**. Le centre d'alertes permet de filtrer, examiner, qualifier et exporter les résultats. Les données persistantes restent dans `.runtime/`.

```powershell
# Vérifier les comportements et conserver les résultats
.\.venv\Scripts\python.exe -m pytest -q --junitxml=evidence/runs/automated-tests.xml
# Exporter les preuves de la session locale, serveur démarré
.\.venv\Scripts\python.exe scripts/collect_evidence.py
# Pipeline ML hors application : exploration, comparaison, évaluation et export dans artifacts/ids_model/
.\.venv\Scripts\python.exe scripts/train_model.py
```

Le script produit `eda.md` (rapport d'exploration), `evaluation.md` (comparaison et résultats sur test), `model.joblib` et `report.json`. L'intégration utilise `from otids.predict import predict`, puis `predict(flux)` sur un dictionnaire, une liste ou un DataFrame. Chaque flux est validé avant le calcul du score.

La [reproduction complète](docs/09-validation-et-guide.md) fixe aussi le modèle de simulation, exécute l'évaluation prospective et mesure le parcours de démonstration sur un état neuf.

## Notebooks d'entraînement

Le dossier [notebooks/](notebooks/) reprend l'exploration et lit les résultats du pipeline commun. Les notebooks 01 à 05 utilisent l'export local créé par `scripts/train_model.py`.

| Notebook | Contenu |
| --- | --- |
| [00 - Exploration des données](notebooks/00_exploration_des_donnees.ipynb) | Classes, valeurs manquantes, distributions, corrélations, doublons, paires d'hôtes, protocoles industriels |
| [01 - Régression logistique](notebooks/01_regression_logistique.ipynb) | Préparation, entraînement, choix du seuil sur validation, coefficients |
| [02 - Arbre de décision](notebooks/02_arbre_de_decision.ipynb) | Idem, avec l'arbre et ses règles |
| [03 - Forêt aléatoire](notebooks/03_foret_aleatoire.ipynb) | Idem, avec l'effet du nombre d'arbres et l'importance par permutation |
| [04 - Gradient boosting](notebooks/04_gradient_boosting.ipynb) | Paramètres, résultats hors pli et compromis rappel/FPR |
| [05 - Comparaison et test final](notebooks/05_comparaison_et_test_final.ipynb) | Lecture des résultats exportés, du test rétrospectif et de la simulation prospective |

Les notebooks utilisent directement les seuils, métriques et fichiers contrôlés produits par le pipeline.

```powershell
.\.venv\Scripts\python.exe -m pip install -r notebooks/requirements.txt
```

## Architecture implémentée

```mermaid
flowchart LR
    A[ToN_IoT ou sessions OT simulées] --> B[Validation du schéma et pseudonymisation]
    B --> C[Séparation par paires ou sessions]
    C --> D[Nettoyage train et comparaison sur trois plis]
    D --> E[Modèle et seuil figés]
    E --> F[Activation explicite]
    F --> G[API FastAPI et rejeu avec règle de conduit simulée]
    G --> H[SQLite : flux, alertes et audit]
    H --> I[Interface française et exports]
```

SQLite remplace PostgreSQL pour ce jalon local. Le service écoute uniquement sur la boucle locale ; il ne capture ni n'injecte de trafic sur un réseau réel. L'authentification multi-utilisateur, la migration PostgreSQL, la capture PCAP/Zeek et le déploiement segmenté restent à réaliser.

## Captures et enregistrements

Les preuves historiques se trouvent localement dans `evidence/screenshots/` et `evidence/runs/`, ignorés par Git. Les preuves du volet Personne 3 se trouvent dans [livrables/personne-3/preuves/](livrables/personne-3/preuves/), avec un [manifeste d'intégrité](livrables/personne-3/preuves/manifest.json). Elles comprennent captures UI, réception du modèle, triage, audit, contrôles HTTP et résultats des tests. Le rapport final et la présentation restent à préparer.

Le CSV ToN_IoT ne contient pas d'horodatage. Les variables du modèle excluent les identifiants réseau. Le nettoyage dépendant des labels intervient après le découpage, dans l'entraînement. Le test historique du gradient boosting à 38,2 % de faux positifs reste documenté dans les preuves d'origine. Les résultats actuels utilisent un autre protocole et une autre partition rétrospective.

## Feuille de route

Cocher une étape seulement lorsque sa preuve est disponible dans le dépôt ou accessible par un lien documenté.

- [x] Rassembler les six documents initiaux de cadrage et de conception.
- [x] Fixer le périmètre du prototype local et tracer les écarts aux propositions initiales.
- [x] Choisir le corpus et enregistrer sa source, ses conditions d'utilisation, sa version et son empreinte.
- [x] Réaliser l'exploration, les contrôles qualité et le découpage entraînement/validation/test.
- [x] Implémenter le prétraitement et un modèle de référence reproductibles.
- [x] Comparer les modèles candidats et documenter le choix du seuil.
- [x] Intégrer l'inférence, l'API, le stockage et le tableau de bord.
- [x] Tester les scénarios nominaux, les cas dégradés et le rejeu contrôlé.
- [ ] Publier le rapport d'évaluation, le guide de reproduction et la démonstration.

## Décisions à suivre

| Sujet | Position actuelle | Prochaine action |
| --- | --- | --- |
| Corpus | ToN_IoT réseau officiel, téléchargé via UNSW | Ajouter une validation temporelle sur un nouveau corpus OT |
| Technologies | FastAPI, scikit-learn, SQLite et interface web locale ; versions dans requirements.txt | Ajouter authentification, PostgreSQL et déploiement segmenté |
| Évaluation | Quatre candidats, séparation par paires ou sessions et seuil choisi par validation groupée | Évaluer le protocole sur de nouvelles simulations avant toute extension de périmètre |

Pour toute décision importante, conserver la date, le motif, les conséquences et un lien vers le document ou le commit correspondant.

## Consulter le dépôt

```sh
git clone https://github.com/Bouch-Anass/Cybers-curit-industrielle-d-tection-d-intrusion-sur-r-seau-OT.git ot-ids
cd ot-ids
```

Les PDF initiaux restent dans `week 1/`. Pour l'application, suivre les instructions **Lancer le prototype** ci-dessus.

## Mettre à jour ce README

À chaque semaine ou jalon :

1. Actualiser la date, l'étape actuelle et la prochaine étape dans **État actuel**.
2. Ajouter les livrables à l'index avec des liens relatifs ; encoder les espaces en `%20`.
3. Mettre à jour la feuille de route à partir des preuves disponibles.
4. Consigner les décisions, les limites et les points bloquants ; relier tout résultat à sa configuration et à sa version de données.
5. Ajouter une entrée datée en tête du journal ci-dessous, puis inclure le README dans le même commit que les changements décrits.

Conserver les sections stables de présentation et utiliser le journal pour l'historique. Lorsque le journal devient long, déplacer les anciennes entrées dans un fichier `CHANGELOG.md` et ajouter un lien ici. Conserver aussi les sources éditables des futurs livrables lorsqu'elles sont disponibles.

Modèle à copier pour la prochaine entrée :

```markdown
### AAAA-MM-JJ - Semaine N : titre du jalon

- Réalisé : travaux terminés et liens vers les livrables.
- Vérification / résultats : contrôles effectués, mesures et références des exécutions, ou « non évalué ».
- Décisions : choix retenus et justification, ou « aucune nouvelle décision ».
- Limites / blocages : points ouverts et impact sur la suite.
- Suite : prochaines actions concrètes.
```

## Journal d'avancement

### 2026-11-22 · Revue et validation de la simulation OT

- Protocole révisé : séparation avant nettoyage, comparaison sur trois plis, test ToN_IoT rétrospectif et évaluation indépendante de la simulation.
- Démonstration : règle de conduit hors ligne, contexte des alertes, triage, contrôle de la remise et reprise après incident.
- Vérifications et écarts : voir le [dossier de validation](evidence/validation/) et le [guide](docs/09-validation-et-guide.md).

### 2026-11-02 - Personne 3 : réception, sécurité et démonstration

- Réalisé : import du paquet local de Personne 2, contrôle du contrat et comparaison de `predict()` avec le détecteur ; activation distincte ; vue Sécurité & intégration ; matrice menace/protection et guide de démonstration.
- Vérification : 27 tests réussis, 9 contrôles HTTP réussis ; import et activation via l'interface, rejeu de 100 flux, 73 alertes, qualification d'un faux positif avec historique. Captures et enregistrements dans `livrables/personne-3/preuves/`.
- Décisions : conserver la formation, la sélection et le seuil de Personne 2 ; état séparé dans `.runtime/personne3/`, port 8766 ; usage CSV passif uniquement.
- Limites : faux positifs 38,2 %, absence de validation Modbus et d'authentification multi-utilisateur. Segmentation, MFA et collecte industrielle restent des propositions / travaux futurs. SHA-256 vérifie l'intégrité, pas l'authenticité d'un export.
- Suite : revue par le groupe puis publication sur demande ; aucune publication effectuée pour ce volet.

### 2026-10-31 - Cartographie des menaces et bonnes pratiques

- Réalisé : [07 - Cartographie des menaces](docs/07-cartographie-des-menaces.md) et [08 - Bonnes pratiques de sécurisation](docs/08-bonnes-pratiques-securisation.md). Ces documents complètent les livrables 1 et 6 du cadrage : inventaire, flux autorisés, registre des risques, identifiants ATT&CK et recommandations, absents des documents de la semaine 1.
- Vérification / résultats : identifiants vérifiés sur ATT&CK for ICS v20 le 31 octobre 2026 ; certaines techniques ont changé d'identifiant (T0855 → T1692.001, T0856 → T1692.002, T0812 → T1694.001, T0857 → T1693.001). Taux de détection par type tirés de l'exécution `02cb8a5c1b67`. Le corpus ne contient aucun flux vers le port 502.
- Décisions : architecture de référence fictive (ligne de remplissage) ; échelle de risque vraisemblance × impact sur 4 niveaux ; refus par défaut entre zones.
- Limites / blocages : les scénarios sur protocoles industriels (S3, S7, S10) n'ont pas d'équivalent dans ToN_IoT ; la gravité par criticité d'actif et la règle sur la matrice des flux sont proposées, pas implémentées.
- Adaptation du volet ML : le rapport d'évaluation relie chaque type d'attaque à sa menace, sa technique ATT&CK et son risque (`otids/threats.py`), et indique la couverture du registre des risques. Sur l'exécution `02cb8a5c1b67`, les risques élevés R03 (commande Modbus) et R04 (rançongiciel) n'ont aucune preuve de détection sur test. Le rapport d'exploration compte les flux vers les ports industriels (0 vers Modbus 502).
- Suite : faire valider l'architecture et les cotations par l'équipe ; implémenter la règle sur la matrice des flux et la gravité par actif dans le prototype.

### 2026-10-31 - Volet ML : exploration, comparaison et remise du modèle

- Réalisé : rapport d'exploration automatique sur les 44 colonnes brutes (`otids/eda.py`) ; comparaison de la régression logistique, de l'arbre de référence, de la forêt aléatoire et du gradient boosting (`HistGradientBoostingClassifier` de scikit-learn, même famille que XGBoost, sans dépendance ajoutée) ; rapport d'évaluation en français (`otids/reports.py`) ; script `scripts/train_model.py` ; fonction `predict()` (`otids/predict.py`).
- Vérification / résultats : 18 tests réussis ; CSV officiel retéléchargé, empreinte identique à `evidence/dataset-source.json`. Sur validation, les quatre modèles atteignent FPR ≤ 5 % ; forêt et gradient boosting sont quasi à égalité (rappel 99,7 % contre 99,8 %). Test : rappel 99,8 %, précision 86,3 %, FPR 38,2 %. Le FPR de test est supérieur à celui de la forêt aléatoire retenue le 12 octobre (33,9 %), mais aucun choix n'a été modifié après lecture du test.
- Décisions : règle de sélection inchangée ; importance des variables par permutation sur validation, applicable à tous les modèles ; métriques complétées par l'accuracy, les faux négatifs et les attaques manquées par type.
- Limites / blocages : la validation (1 763 flux normaux, 188 paires d'hôtes) ne prédit pas le FPR de test et ne départage pas les deux meilleurs modèles ; seulement 5 flux `backdoor` dans le test, tous manqués ; aucun `ransomware` dans le test (1 414 flux après nettoyage, tous sur des paires d'hôtes affectées à train ou validation).
- Suite : validation croisée par groupes (`GroupKFold`) sur train + validation pour la sélection et le seuil, sans réutiliser le test pour décider.

### 2026-10-12 - Prototype local et preuves d'exécution

- Réalisé : import officiel via UI, pipeline ML, modèle versionné, API, tableau de bord, rejeu, triage audité et exports.
- Vérification : tests automatisés et parcours UI ; résultats détaillés dans `evidence/runs/`.
- Correction : vérification du rechargement à tolérance numérique explicite (1e-12), décisions identiques ; correction du champ de quantité du rejeu après essai UI.
- Limites : faux positifs élevés sur test, authentification et validation OT indépendante à compléter ; aucune revendication de maturité production.
- Suite : poursuivre la validation ; utiliser les captures et les enregistrements pour rédiger plus tard le rapport et la présentation.

### 2026-09-22 - Semaine 1 : documentation initiale

- Réalisé : ajout des six PDF de cadrage, besoins, étude, normes, architecture et modèle de données ; structuration du README pour le suivi continu.
- Vérification / résultats : inventaire documentaire disponible ; aucune évaluation expérimentale à ce stade.
- Décisions : les technologies et le corpus mentionnés restent des propositions de conception.
- Limites / blocages : le dépôt ne contient pas encore d'implémentation, de corpus ni de modèle entraîné.
- Suite : revoir les documents, confirmer le corpus et préparer le premier pipeline de données.
