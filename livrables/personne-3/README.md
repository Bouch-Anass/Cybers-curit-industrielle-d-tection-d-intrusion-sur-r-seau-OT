# Personne 3 — Sécurisation, intégration et démonstration

Les sections et captures ci-dessous documentent l'exécution historique du 2 novembre. Pour le modèle actuel, le rejeu simulé et les commandes de vérification, utiliser le [guide de validation](../../docs/09-validation-et-guide.md).

Ce volet répond à deux questions : comment réduire les risques identifiés par Personne 1, et comment rendre le modèle de Personne 2 utilisable par un analyste ? Le périmètre est un prototype académique local, passif, sur des flux ToN_IoT rejoués. Il ne pilote aucun équipement industriel.

## Répartition du travail et contribution

| Base fournie par le groupe | Travail de ce volet |
| --- | --- |
| Personne 1 : procédé fictif, actifs, menaces et risques | Relier ces risques à des mesures concrètes, à leur état d'implémentation et aux limites de détection |
| Personne 2 : préparation, comparaison de quatre modèles, `predict()` et artefact exporté | Recevoir cet artefact, vérifier le contrat et les décisions, puis l'intégrer au parcours utilisateur |
| Prototype existant : API, tableau de bord, triage, rejeu et audit | Ajouter l'import du modèle et une vue Sécurité & intégration ; vérifier le parcours complet et conserver les preuves |

Les fichiers de formation de Personne 2 restent inchangés. Les essais utilisent un nouvel état dans `.runtime/personne3/` afin de préserver l'ancienne démonstration.

## 1. Menaces et réduction du risque

Les références Rxx viennent de la [cartographie de Personne 1](../../docs/07-cartographie-des-menaces.md). Les recommandations détaillées restent dans le [document 08](../../docs/08-bonnes-pratiques-securisation.md).

| Menace | Comment la détecter / observer ? | Comment réduire le risque ? | Ce que le prototype prouve |
| --- | --- | --- | --- |
| Scan réseau (R01) | Volume et structure des flux ; revue des nouvelles communications | ACL entre zones, services nécessaires seulement, segmentation | Score binaire et alertes sur le corpus ; pas d'attribution automatique « scan » |
| DoS (R02) | Évolution du volume/rythme, disponibilité des services, alertes IDS | Filtrage et limitation de débit évalués avec l'exploitant ; isolation des zones | Rejeu, score, alerte et triage ; aucun filtrage réel |
| Commande PLC non autorisée (R03) | Matrice des communications et inspection du protocole industriel | Refus par défaut, autorisation des seules sources de supervision/ingénierie nécessaires | Aucune preuve de détection Modbus dans le corpus actuel ; règle réseau proposée |
| Compte HMI / accès distant volé (R06) | Logs d'authentification, changements de privilèges, connexions inhabituelles | Comptes nominatifs, moindre privilège, bastion et MFA sur accès distant compatible | Pas d'identités multi-utilisateur ; `session-locale` n'est pas une authentification |
| Malware / rançongiciel (R04) | Surveillance hôte et réseau, intégrité des fichiers, disponibilité | Isolation, allowlisting adapté, sauvegardes et restauration testée | Pas de ransomware dans le test actuel ; aucune garantie de détection de ce risque |

Ces protections diminuent le risque par couches. L'IDS apporte une observation ; il ne remplace ni les contrôles d'accès, ni les protections du procédé, ni la décision humaine.

## 2. Pourquoi IT → pare-feu → DMZ → pare-feu → OT ?

```mermaid
flowchart LR
    IT[Entreprise IT] --> F1[Pare-feu : flux explicitement autorisés]
    F1 --> DMZ[DMZ : bastion et relais nécessaires]
    DMZ --> F2[Pare-feu : conduits OT limités]
    F2 --> OT[Supervision OT et PLC]
```

Il s'agit de l'architecture de référence proposée, pas d'un réseau déployé par l'application. Chaque conduit possède un besoin, une source, une destination et un service autorisés ; la DMZ ne doit pas devenir une passerelle générale vers les automates. Le refus par défaut réduit les chemins d'accès à partir d'un poste IT compromis. L'accès distant passe par le bastion, avec autorisation et journalisation. Les changements sont à valider avec l'exploitation OT pour préserver disponibilité et sûreté.

Dans le prototype, les protections réellement présentes sont différentes et plus limitées : service sur boucle locale, vérification du client et du Host, contrôle d'origine des écritures, validation stricte des flux, empreinte et schéma des modèles, activation explicite, versions du triage et audit en ajout uniquement. Elles protègent la démonstration locale ; elles ne constituent pas une segmentation industrielle.

## 3. Intégration passive du modèle

```mermaid
flowchart LR
    A[CSV de laboratoire] --> B[Flux validés : ton-flow-v1]
    B --> C[Prétraitement et modèle de Personne 2]
    C --> D{Score supérieur ou égal au seuil ?}
    D -->|Oui| E[Alerte : contexte, score, modèle et explication]
    D -->|Non| F[Décision normale pour ce flux]
    E --> G[Interface et qualification humaine]
```

En réseau industriel, une sonde recevrait une **copie passive** via un port miroir/SPAN ou un mécanisme équivalent, puis produirait les mêmes caractéristiques. Ce collecteur et sa compatibilité ne sont pas implémentés. Le procédé est capteurs → PLC → actionneurs, avec échanges SCADA/HMI ↔ PLC. L'IDS reste hors de cette boucle et n'envoie aucune commande au PLC.

### Contrat de remise Personne 2 → Personne 3

1. Produire l'export local avec `scripts/train_model.py` dans `artifacts/ids_model/` : `model.joblib`, `report.json`, `replay.csv`.
2. Dans **Évaluation des modèles**, cliquer **Importer le modèle local**. Aucun chemin arbitraire ou téléchargement de modèle distant n'est accepté.
3. L'import copie un instantané, vérifie SHA-256 et schéma, ordre des 12 variables, nom et seuil du modèle, puis compare jusqu'à 32 flux entre `predict()` et le détecteur intégré (tolérance de score 1e-12, décisions identiques).
4. Le modèle devient candidat, sans remplacer le modèle actif. Cliquer **Activer ce candidat** pour le mettre en service.
5. Le journal enregistre réception et activation séparément. Les fichiers du modèle de Personne 2 et son seuil ne sont pas modifiés. Les autres candidats comparés restent dans son export d'origine.

Un hash contrôle l'intégrité par rapport au rapport ; il ne prouve pas l'authenticité de l'auteur. Les fichiers joblib sont réservés aux exports locaux de confiance. Les modèles des notebooks autonomes ne constituent pas directement le paquet API : le script partagé fournit le format attendu.

## 4. Parcours de démonstration (5 à 8 minutes)

Depuis la racine du projet, avec les dépendances installées :

```powershell
# À exécuter si l'export n'a pas encore été préparé
.\.venv\Scripts\python.exe scripts/train_model.py
# État de démonstration séparé, port 8766
.\run-personne3.ps1
```

Ouvrir [la démonstration locale](http://127.0.0.1:8766).

| Étape | Manipulation | Message à expliquer |
| --- | --- | --- |
| 1 | Ouvrir le tableau de bord sans modèle actif | L'inférence reste indisponible ; le système ne fabrique pas un score |
| 2 | Importer le modèle de Personne 2, puis l'activer | Réception vérifiée, seuil conservé, activation volontaire |
| 3 | Lancer le rejeu de 100 flux à 10 flux/s | Lecture hors ligne ; aucun trafic envoyé à une installation |
| 4 | Ouvrir une alerte et examiner ses éléments | Le modèle prédit normal/attaque ; le type du corpus est seulement une vérité terrain |
| 5 | Qualifier une alerte avec un commentaire puis filtrer | La décision humaine, son heure et ses versions restent dans l'historique |
| 6 | Ouvrir Sécurité & intégration | Présenter menace → observation → protection ; distinguer implémenté, proposé et restant |
| 7 | Exporter le dossier de session et montrer le journal | Les informations présentées possèdent des traces réutilisables |

Pour illustrer un faux positif, choisir une alerte dont le label du corpus est `normal` et l'expliquer comme un exemple pédagogique. Le niveau élevé/moyen vient du score ; il n'est pas une mesure de l'impact physique sur un actif. « Normal » pour un flux ou absence d'alerte ne signifie pas que le réseau est sûr.

## 5. Preuves et vérification

Les preuves de ce volet sont dans [preuves/](preuves/), hors des dossiers d'évidence historiques ignorés par Git. Aucun envoi n'est effectué automatiquement.

| Capture | Ce qu'elle documente |
| --- | --- |
| [01 — Sans modèle](preuves/01-sans-modele.jpg) | État initial : pas de score inventé |
| [02 — Modèle reçu](preuves/02-modele-recu.jpg) | Le modèle de Personne 2 est candidat avant activation |
| [03 — Rejeu](preuves/03-rejeu.jpg) | 100 flux traités et 73 alertes dans cette démonstration |
| [04 — Explication](preuves/04-explication-alerte.jpg) | Score, contexte et label du corpus séparés |
| [05 — Qualification](preuves/05-qualification.jpg) | Commentaire de l'analyste et historique |
| [06 — Filtres](preuves/06-filtre.jpg) | Un faux positif UDP retrouvé par filtres combinés |
| [07 — Sécurité](preuves/07-securite-integration.jpg) | Architecture proposée, contrôles réels et réception du modèle |
| [08 — Journal](preuves/08-journal.jpg) | Import, activation, rejeu et triage horodatés |

Les [essais HTTP](preuves/api-checks.json), le [dossier de session](preuves/session.json), le [triage détaillé](preuves/triage.json), l'[export CSV](preuves/alerts.csv) et les [résultats des tests](preuves/tests.xml) complètent les images. Leur [manifeste SHA-256](preuves/manifest.json) permet de vérifier les fichiers.

```powershell
# Tests dans un nouveau dossier temporaire de travail ; suffixe différent à chaque essai
$env:OMP_NUM_THREADS = '2'
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.runtime/p3-tests-NOUVEAU --junitxml=livrables/personne-3/preuves/tests.xml
# Serveur Personne 3 actif : contrôles HTTP, exports et manifeste SHA-256
.\.venv\Scripts\python.exe scripts/check_personne3.py
```

Les tests couvrent notamment l'import fidèle, l'activation séparée, le refus d'un export corrompu ou incompatible, les requêtes interdites, les erreurs de schéma, le triage concurrent et la reprise après redémarrage. Le manifeste permet de vérifier l'intégrité des captures et enregistrements ; il n'est pas une certification de sécurité.

## 6. Limites et travail restant

- La qualité de détection relève du volet ML : la référence du 31 octobre conserve 38,2 % de faux positifs sur test, malgré 99,8 % de rappel global. Aucun réglage sur le test déjà consulté n'est fait ici.
- Le corpus ne démontre pas la détection de commandes Modbus malveillantes. Les cinq exemples backdoor du test sont manqués et ransomware est absent du test.
- Authentification nominative, rôles, MFA, pare-feu/ACL industriels et déploiement segmenté sont à réaliser/valider avant toute utilisation partagée ou industrielle.
- L'audit protège contre les changements par l'application, pas contre un administrateur ayant accès au fichier SQLite.
- La collecte réseau, la validation sur installation OT et les actions de blocage sont hors du prototype local.

La contribution Personne 3 consiste donc en une stratégie de protection justifiée et une intégration vérifiée et démontrable, avec des limites explicites. Elle ne revendique pas une sécurisation effective d'une usine.
