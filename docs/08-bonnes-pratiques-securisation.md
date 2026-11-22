# Bonnes pratiques de sécurisation : défense en profondeur

Projet 6 – Cybersécurité industrielle · Livrable 6 · version 1.0 · 31 octobre 2026

Ce document propose les mesures qui traitent les risques du registre du [document 07](07-cartographie-des-menaces.md) (section 7). Il s'applique à l'architecture de référence de ce document. Les mesures du document 04 (§8) protègent le **prototype** ; celles-ci protègent l'**installation surveillée**.

## 1. Principes propres à l'OT

- **La disponibilité et la sûreté passent avant tout.** Une mesure qui risque d'arrêter le procédé doit être validée par le responsable OT et testée hors production.
- **Pas de blocage automatique.** Une détection déclenche une qualification humaine. Couper un flux de commande peut être plus dangereux que l'attaque elle-même (document 04, §10).
- **Fenêtres de maintenance rares.** Les correctifs et les changements de configuration sont planifiés, validés par le constructeur et réversibles.
- **Équipements anciens.** Quand un automate ne peut pas être sécurisé lui-même, la protection se fait autour de lui : segmentation, filtrage, surveillance.
- **Défense en profondeur.** Aucune mesure n'est suffisante seule. Chaque risque élevé est traité par au moins deux couches indépendantes.

La colonne « FR » renvoie aux exigences fondamentales de l'IEC 62443 :

| Code | Exigence |
| --- | --- |
| FR1 | Identification et authentification |
| FR2 | Contrôle d'usage |
| FR3 | Intégrité du système |
| FR4 | Confidentialité des données |
| FR5 | Flux de données restreints |
| FR6 | Réponse rapide aux événements |
| FR7 | Disponibilité des ressources |

## 2. Mesures par couche

### M1 – Gouvernance et organisation (NIST CSF : Govern, Identify)

| ID | Mesure | Risques | FR | Contrainte OT |
| --- | --- | --- | --- | --- |
| M1.1 | Tenir à jour l'inventaire et la matrice des flux du document 07 ; les revoir à chaque modification de l'installation | Tous | FR5 | Le responsable OT valide les flux |
| M1.2 | Revoir le registre des risques avant chaque version majeure (checklist du document 04, §11) | Tous | — | — |
| M1.3 | Gestion des changements : toute modification de programme ou de configuration fait l'objet d'une demande approuvée, d'une fenêtre de maintenance et d'une sauvegarde avant et après | R06, R07 | FR3 | Prévoir une procédure d'urgence tracée |
| M1.4 | Sensibiliser au hameçonnage, aux supports amovibles et à la conduite à tenir en cas d'alerte | R04, R10 | — | Formation commune IT/OT (document 01, §10) |

### M2 – Architecture réseau : zones et conduits

| ID | Mesure | Risques | FR | Contrainte OT |
| --- | --- | --- | --- | --- |
| M2.1 | Refus par défaut entre zones. Aucun conduit direct IT ↔ OT. Aucun hôte connecté à deux zones à la fois | R02, R04 | FR5 | Recenser les flux réels avant de bloquer, pour ne pas couper un échange oublié |
| M2.2 | Réplication de l'historian initiée depuis l'OT et à sens unique ; passerelle unidirectionnelle en option. Aucun flux de l'OT vers Internet | R08 | FR5 | Les rapports IT n'utilisent que la réplique |
| M2.3 | Réseau dédié pour SIS-01 : lecture seule depuis la supervision, programmation uniquement en local | R07 | FR5 | Exigence d'indépendance de la fonction de sûreté |
| M2.4 | Préparer en observation une politique Modbus pour F01 et F02 (SCADA/IHM vers les PLC, opérations nécessaires uniquement), et F03 (SCADA vers SIS, lecture seule). Autoriser F04 séparément, via le protocole constructeur et pendant la fenêtre de maintenance approuvée | R03 | FR5, FR3 | Vérifier les flux et la compatibilité en laboratoire avant toute application sur site |
| M2.5 | Isoler chaque service de la DMZ dans son segment ; HIST-DMZ ne peut initier aucune connexion vers l'OT | R09 | FR5 | — |

### M3 – Accès et identités

| ID | Mesure | Risques | FR | Contrainte OT |
| --- | --- | --- | --- | --- |
| M3.1 | Accès distant uniquement par VPN avec MFA et le bastion JUMP-01. Approbation préalable, durée limitée, session enregistrée, compte nominatif par intervenant | R06 | FR1, FR2 | Garder un accès d'urgence documenté et testé |
| M3.2 | Supprimer les mots de passe par défaut et les comptes partagés sur automates, IHM et commutateurs ; verrouillage après échecs répétés | R06 | FR1 | Sur l'IHM, un verrouillage ne doit pas empêcher la conduite : privilégier l'alerte |
| M3.3 | Moindre privilège : rôles opérateur, ingénieur et administrateur distincts sur SCADA et IHM ; seule ENG-01 peut programmer | R06, R08 | FR2 | — |
| M3.4 | Comptes OT séparés de l'annuaire IT ; aucun identifiant réutilisé entre IT et OT | R04 | FR1 | L'OT doit fonctionner si l'annuaire IT est indisponible |

### M4 – Durcissement des équipements

| ID | Mesure | Risques | FR | Contrainte OT |
| --- | --- | --- | --- | --- |
| M4.1 | Automates verrouillés en mode RUN (clé ou protection en écriture) hors maintenance ; SIS en mode protégé | R03, R07 | FR3 | Procédure de passage en mode programmation liée à M1.3 |
| M4.2 | Désactiver les services inutiles (web, FTP, Telnet) des automates et de l'IHM. Durcir l'application web de HIST-DMZ : validation des entrées, en-têtes de sécurité, mises à jour | R09 | FR3 | Vérifier auprès du constructeur qu'un service n'est pas nécessaire à la supervision |
| M4.3 | Correctifs diffusés par PATCH-01 après validation du constructeur ; liste blanche d'applications sur les postes Windows OT | R04, R09 | FR3 | Tester sur un poste de recette avant déploiement |
| M4.4 | Interdire les supports amovibles et les ordinateurs non gérés en zone OT ; utiliser des postes de maintenance dédiés | R10, R01 | FR3 | Fournir un circuit de transfert de fichiers légitime |
| M4.5 | Station de décontamination : analyse de tout support avant transfert vers ENG-01 | R10 | FR3 | — |

### M5 – Réseau local (couche 2)

| ID | Mesure | Risques | FR | Contrainte OT |
| --- | --- | --- | --- | --- |
| M5.1 | Désactiver les ports inutilisés ; restreindre les adresses MAC autorisées par port ou utiliser 802.1X sur les commutateurs OT | R05, R01 | FR5 | Prévoir les remplacements d'équipements |
| M5.2 | Inspection ARP dynamique et surveillance DHCP ; entrées ARP statiques entre SCADA-01 et les automates | R05 | FR3 | À configurer en fenêtre de maintenance |

### M6 – Surveillance et détection (NIST CSF : Detect)

| ID | Mesure | Risques | FR | Contrainte OT |
| --- | --- | --- | --- | --- |
| M6.1 | Sonde passive IDS-01 sur port SPAN, avec le modèle ML du prototype. Journaux centralisés et horodatés (NTP, flux F11) | R01, R02, R08 | FR6 | La sonde n'émet jamais sur le réseau OT |
| M6.2 | Règles sur la matrice des flux (document 07, §11) et inspection Modbus des écritures et des sources | R03, R05 | FR6 | Complète le modèle sur ses angles morts (document 07, §10) |
| M6.3 | Alerte sur tout changement de programme ou de mode des automates et du SIS, corrélée aux demandes de changement M1.3 | R03, R06, R07 | FR6 | — |
| M6.4 | Aucune action automatique : chaque alerte est qualifiée par un analyste, puis décidée avec le responsable OT | Tous | FR6 | Conforme au périmètre du prototype |

### M7 – Disponibilité et reprise (NIST CSF : Recover)

| ID | Mesure | Risques | FR | Contrainte OT |
| --- | --- | --- | --- | --- |
| M7.1 | Sauvegardes hors ligne et non modifiables des programmes d'automates, configurations SCADA et IHM, historian et commutateurs ; restauration testée | R04 | FR7 | Sauvegarder aussi les versions de logiciels d'ingénierie nécessaires |
| M7.2 | Plan de reprise : ordre de restauration, poste SCADA de secours, conduite locale en mode dégradé documentée | R04 | FR7 | Exercice au moins annuel |
| M7.3 | Limitation de débit et priorité au trafic Modbus SCADA ↔ automates sur le réseau de contrôle | R02 | FR7 | — |
| M7.4 | Redondance de conduite : IHM-01 permet de conduire la ligne si SCADA-01 est indisponible | R02 | FR7 | — |

### M8 – Réponse aux incidents (NIST CSF : Respond)

Le cycle du document 04 (§10), adapté à cette installation :

1. **Détection** : alerte du prototype, règle de flux ou signalement d'un opérateur.
2. **Qualification** par l'analyste dans le centre d'alertes. Statut, commentaire et historique sont conservés.
3. **Décision avec le responsable OT** : faut-il agir sans mettre le procédé en danger ?
4. **Confinement** du côté le moins risqué pour le procédé. On coupe par exemple le conduit C1 ou C2, pas le réseau des automates.
5. **Conservation des preuves** : captures, journaux, état des automates.
6. **Correction, puis restauration** à partir des sauvegardes M7.1.
7. **Retour d'expérience** : mise à jour du registre des risques et de la matrice des flux (M1.1, M1.2).

## 3. Couverture des risques

| Risque | Niveau initial | Mesures | Couches indépendantes | Niveau résiduel |
| --- | --- | --- | --- | --- |
| R03 Commande Modbus non autorisée | 9 élevé | M2.4, M4.1, M6.2, M6.3 | Réseau, équipement, surveillance | 3 faible |
| R04 Rançongiciel depuis l'IT | 9 élevé | M2.1, M3.4, M4.3, M7.1, M7.2 | Réseau, identités, durcissement, reprise | 4 moyen |
| R06 Abus de l'accès distant | 9 élevé | M3.1, M3.2, M3.3, M1.3 | Identités, organisation | 3 faible |
| R02 Déni de service | 6 moyen | M2.1, M7.3, M7.4 | Réseau, disponibilité | 3 faible |
| R05 Interception | 6 moyen | M5.1, M5.2, M6.2 | Couche 2, surveillance | 3 faible |
| R09 Application web de la DMZ | 6 moyen | M4.2, M4.3, M2.5 | Durcissement, réseau | 2 faible |
| R10 Support amovible | 6 moyen | M4.4, M4.5 | Organisation, durcissement | 3 faible |
| R07 Neutralisation du SIS | 4 moyen | M2.3, M4.1, M6.3 | Réseau, équipement, surveillance | 4 moyen |
| R08 Vol de données | 4 moyen | M2.2, M3.3, M6.1 | Réseau, identités, surveillance | 2 faible |
| R01 Reconnaissance | 3 faible | M4.4, M5.1, M6.1 | Organisation, couche 2, surveillance | 2 faible |

Le risque R04 reste moyen : un rançongiciel peut encore atteindre la DMZ. L'objectif est alors une reprise rapide plutôt qu'une protection absolue.

## 4. Feuille de route proposée

| Horizon | Mesures | Motif |
| --- | --- | --- |
| Immédiat (0 à 3 mois) | M3.1, M3.2, M2.1, M7.1, M4.4, M1.3 et préparation de M2.4 | Pour R03, le responsable OT vérifie la matrice et la politique proposée sur les scénarios S3 et S7 de laboratoire avant de demander un changement réseau |
| Moyen terme (3 à 12 mois) | Validation et déploiement de M2.4, M4.1, M5.2, M4.3, M6.2, M6.3, M2.3 | Mise en œuvre sous réserve des essais et des fenêtres de maintenance |
| Long terme (au-delà de 12 mois) | M2.2 avec passerelle unidirectionnelle ; niveaux de sécurité cibles par zone ; programme de surveillance continu | Investissement et évolution de l'organisation |

| Risque élevé | Responsable proposé | Vérification avant réévaluation du risque |
| --- | --- | --- |
| R03 | Responsable OT et ingénierie réseau | Vérifier les flux attendus, le refus des opérations hors politique et la continuité de la supervision en laboratoire. Le niveau résiduel suppose les contrôles appliqués et cette vérification réussie. |
| R04 | Responsable sécurité et exploitation | Réaliser et chronométrer un exercice de restauration isolé. Le niveau résiduel suppose des sauvegardes valides et restaurables. |
| R06 | Responsable des accès et responsable OT | Contrôler les comptes nominatifs, la validation des accès distants et l'expiration d'une session de test. Le niveau résiduel suppose des revues périodiques et des journaux exploitables. |

Niveaux de sécurité cibles (SL-T de l'IEC 62443) proposés à titre indicatif :
- **SL 3** pour la cellule de contrôle et le SIS, qui doivent résister à un attaquant compétent en systèmes industriels ;
- **SL 2** pour la zone opérations et la DMZ.

Ces niveaux restent à confirmer par une évaluation formelle selon l'IEC 62443-3-2. Le prototype ne revendique aucune conformité (document 04, §1).

## 5. Références

- ISA/IEC 62443-3-2 et 62443-3-3.
- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security*.
- NIST Cybersecurity Framework 2.0.
- CISA, *ICS Recommended Practices*.
- MITRE ATT&CK for ICS v20, section *Mitigations* : <https://attack.mitre.org/mitigations/ics/>.
