# Cartographie des menaces sur une architecture OT de référence

Projet 6 – Cybersécurité industrielle · Livrable 1 · version 1.0 · 31 octobre 2026

Ce document complète les documents 02 (scénarios), 03 (menaces génériques) et 04 (normes). Il les rend concrets : il fixe un procédé et une architecture de référence, recense les actifs et les flux autorisés, détaille les scénarios d'attaque, évalue les risques et relie chaque menace à MITRE ATT&CK for ICS ainsi qu'au corpus utilisé par le modèle.

## 1. Objet et hypothèses

- L'architecture est **fictive** : c'est une hypothèse de conception pour un atelier type, pas la description d'une installation réelle.
- Les échanges entre supervision et automates utilisent Modbus/TCP, **sans authentification ni chiffrement**, comme dans la plupart des installations existantes.
- Une DMZ industrielle, un pare-feu entre zones et un bastion d'accès distant existent déjà (mesures de base). Les mesures recommandées du document 08 ne sont pas encore appliquées.
- Les identifiants ATT&CK sont ceux de la **version v20 d'ATT&CK for ICS**, consultée le 31 octobre 2026. Cette version a regroupé certaines techniques sous de nouveaux identifiants : T1692.001 *Unauthorized Message: Command Message* (anciennement T0855), T1692.002 *Unauthorized Message: Reporting Message* (anciennement T0856), T1694.001 *Insecure Credentials: Default Credentials* (anciennement T0812) et T1693.001 *Modify Firmware: System Firmware* (anciennement T0857). Les sources plus anciennes utilisent les anciens identifiants.

## 2. Procédé et architecture de référence

**Procédé :** une ligne de remplissage d'un produit liquide.
- Une cuve tampon TK-101 est équipée d'un capteur de niveau LT-101.
- Une pompe P-101 et une vanne de dosage V-102 alimentent le remplissage, mesuré par le débitmètre FT-101.
- Un convoyeur M-201 évacue les contenants vers une balance de contrôle WT-201.
- L'automate de sécurité SIS-01 ferme V-102 et arrête P-101 sur niveau très haut (LSHH-101) ou sur arrêt d'urgence.

Les conséquences physiques possibles d'une attaque sont :
- un débordement de cuve ;
- un lot non conforme ;
- l'arrêt de la ligne ;
- dans le pire cas, une atteinte aux personnes si la barrière de sécurité est neutralisée.

Les zones reprennent celles du document 03 et les niveaux du modèle de Purdue. Les plages d'adresses sont fictives.

```mermaid
flowchart TB
    VENDOR["Prestataire de maintenance (Internet)"]
    subgraph IT["Zone IT · niveau 4 · 10.20.0.0/16"]
        PCIT["PC-IT · postes bureautiques"]
        ERP["ERP-01 · gestion de production"]
        AD["AD-01 · annuaire IT"]
    end
    subgraph DMZ["DMZ industrielle · niveau 3,5 · 10.10.35.0/24"]
        JUMP["JUMP-01 · bastion d'accès distant"]
        HDMZ["HIST-DMZ · réplique de l'historian"]
        PATCH["PATCH-01 · relais de mises à jour et NTP"]
    end
    subgraph OPS["Zone opérations OT · niveaux 2-3 · 10.10.2.0/24"]
        SCADA["SCADA-01 · supervision"]
        HMI["IHM-01 · pupitre opérateur"]
        ENG["ENG-01 · station d'ingénierie"]
        HIST["HIST-01 · historian"]
        IDS["IDS-01 · sonde passive et OT Sentinel"]
    end
    subgraph CELL["Cellule de contrôle · niveaux 0-1 · 10.10.1.0/24"]
        PLC1["PLC-01 · remplissage et dosage"]
        PLC2["PLC-02 · convoyeur"]
        IO["IO-01 · capteurs et actionneurs"]
    end
    subgraph SAFETY["Zone de sûreté dédiée"]
        SIS["SIS-01 · automate de sécurité"]
    end
    VENDOR -->|"C1 · VPN + MFA"| JUMP
    PCIT -->|"C2 · HTTPS"| HDMZ
    JUMP -->|"C3 · RDP"| ENG
    HIST -->|"C4 · réplication sortante"| HDMZ
    SCADA -->|"C5 · mises à jour, NTP"| PATCH
    SCADA -->|"C6 · F01"| PLC1
    SCADA -->|"C6 · F01"| PLC2
    HMI -->|"C6 · F02"| PLC1
    HMI -->|"C6 · F02"| PLC2
    ENG -->|"C6 · F04, maintenance"| PLC1
    ENG -->|"C6 · F04, maintenance"| PLC2
    SCADA -->|"C7 · F03, lecture seule"| SIS
    PLC1 --- IO
    PLC2 --- IO
    SIS --- IO
    CELL -.->|"copie SPAN, réception seule"| IDS
```

Le schéma présente les principaux conduits et représente les liaisons physiques de sûreté en traits simples. La matrice §4 précise tous les couples source/destination autorisés, les conditions de maintenance, la réplication, le NTP et le point d'observation. Les écritures réseau vers le SIS sont interdites.

| Conduit | Zones reliées | Protection de base |
| --- | --- | --- |
| C1 | Internet → DMZ | VPN avec authentification multifacteur, terminé sur le bastion |
| C2 | IT → DMZ | Pare-feu ; HTTPS vers la réplique de l'historian uniquement |
| C3 | DMZ → opérations | RDP du bastion vers la station d'ingénierie uniquement |
| C4 | Opérations → DMZ | Réplication initiée depuis l'OT ; aucune connexion entrante |
| C5 | Opérations → DMZ | Téléchargement des mises à jour et synchronisation horaire, initiés depuis l'OT |
| C6 | Opérations → cellule | Modbus/TCP vers PLC-01 et PLC-02 |
| C7 | Opérations → SIS | Lecture d'état seule ; aucune écriture réseau |

Il n'existe **aucun conduit direct entre la zone IT et la zone OT** : tout échange passe par la DMZ.

## 3. Inventaire des actifs

Échelle de criticité. Elle suit l'ordre de priorité OT du document 03 : sûreté, disponibilité, intégrité, puis confidentialité.

| Niveau | Signification |
| --- | --- |
| 4 – Critique | Atteinte possible à la sûreté des personnes ou de l'installation |
| 3 – Élevée | Arrêt ou altération du procédé |
| 2 – Moyenne | Perte de visibilité ou de données d'exploitation, sans arrêt immédiat |
| 1 – Faible | Impact limité au système d'information |

| ID | Actif | Zone · niveau | Fonction | Interfaces réseau | Criticité | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| IO-01 | Capteurs et actionneurs (LT-101, FT-101, P-101, V-102, M-201, WT-201) | Cellule · 0 | Mesure et action physique | Câblage d'E/S, pas d'IP | 4 | Effet physique direct |
| SIS-01 | Automate de sécurité | Sûreté · 1 | Arrêt d'urgence, sécurité trop-plein | Modbus/TCP 502 en lecture seule ; programmation locale avec clé | 4 | Dernière barrière de sûreté de la ligne fictive |
| ENG-01 | Station d'ingénierie | Opérations · 2 | Programmation et sauvegarde des automates | Protocoles de programmation ; RDP depuis JUMP-01 | 4 | Peut reprogrammer les automates : actif le plus puissant pour un attaquant |
| PLC-01 | Automate de remplissage | Cellule · 1 | Régulation du niveau et du dosage | Modbus/TCP 502 (serveur) ; programmation | 3 | Une consigne erronée provoque un débordement ou un lot non conforme |
| PLC-02 | Automate du convoyeur | Cellule · 1 | Pilotage du convoyeur et de la pesée | Modbus/TCP 502 (serveur) ; programmation | 3 | Arrêt de ligne, risque mécanique |
| SCADA-01 | Serveur de supervision | Opérations · 2 | Alarmes, conduite centralisée | Modbus/TCP (client) ; OPC UA 4840 | 3 | Sa perte fait conduire le procédé à l'aveugle |
| IHM-01 | Pupitre opérateur | Opérations · 2 | Conduite locale | Modbus/TCP (client) | 3 | Seul moyen de conduite si SCADA-01 tombe |
| SW-01/02 | Commutateurs industriels | Cellule et opérations | Réseau OT, port SPAN | Administration locale | 3 | Point de passage de toutes les commandes ; cible des attaques d'interception |
| FW-01 | Pare-feu inter-zones | Frontières | Filtrage des conduits C1 à C7 | Administration hors bande | 3 | Contrôle tous les conduits |
| JUMP-01 | Bastion d'accès distant | DMZ · 3,5 | Entrée unique des prestataires | VPN, RDP | 3 | Seul chemin d'administration depuis l'extérieur |
| HIST-01 | Historian | Opérations · 3 | Séries temporelles, traçabilité des lots | OPC UA 4840 ; réplication | 2 | Perte de traçabilité, pas d'arrêt du procédé |
| IDS-01 | Sonde passive et OT Sentinel | Opérations · 3 | Détection d'intrusions | Port SPAN en réception seule ; HTTP en boucle locale | 2 | Sa perte supprime la visibilité sans affecter le procédé |
| HIST-DMZ | Réplique de l'historian | DMZ · 3,5 | Rapports pour l'IT | HTTPS 443 | 2 | Exposée à l'IT ; point de pivot possible |
| PATCH-01 | Relais de mises à jour et NTP | DMZ · 3,5 | Correctifs validés, heure de référence | HTTPS 443, NTP 123/udp | 2 | Une mise à jour piégée atteindrait l'OT |
| ERP-01 | Gestion de production | IT · 4 | Ordres de fabrication | Réseau IT | 2 | Perte de productivité, sans effet direct sur le procédé |
| AD-01 | Annuaire IT | IT · 4 | Comptes de l'entreprise | Réseau IT | 2 | Les comptes OT ne doivent pas en dépendre |
| PC-IT | Postes bureautiques | IT · 4 | Messagerie, bureautique | Réseau IT, Internet | 1 | Point d'entrée le plus fréquent (hameçonnage) |

## 4. Matrice des flux autorisés

Le principe est le **refus par défaut** : tout flux absent de ce tableau est interdit (IEC 62443, exigence fondamentale FR5 *Restricted data flow*).

| ID | Source | Destination | Protocole · port | Conduit | Condition | Justification |
| --- | --- | --- | --- | --- | --- | --- |
| F01 | SCADA-01 | PLC-01, PLC-02 | Modbus/TCP 502, lecture et écriture | C6 | Permanent | Supervision et conduite |
| F02 | IHM-01 | PLC-01, PLC-02 | Modbus/TCP 502, lecture et écriture | C6 | Permanent | Conduite locale |
| F03 | SCADA-01 | SIS-01 | Modbus/TCP 502, lecture seule (FC 03/04) | C7 | Permanent | Remontée de l'état de sécurité |
| F04 | ENG-01 | PLC-01, PLC-02 | Protocole de programmation du constructeur | C6 | Fenêtre de maintenance validée par le responsable OT | Modification de programme |
| F05 | SCADA-01 | HIST-01 | OPC UA 4840 | Interne | Permanent | Archivage des mesures |
| F06 | HIST-01 | HIST-DMZ | OPC UA 4840 ou HTTPS 443, sortant | C4 | Permanent | Mise à disposition des données pour l'IT |
| F07 | PC-IT | HIST-DMZ | HTTPS 443 | C2 | Comptes nominatifs | Consultation des rapports |
| F08 | Prestataire | JUMP-01 | VPN + MFA | C1 | Sur demande, durée limitée | Maintenance à distance |
| F09 | JUMP-01 | ENG-01 | RDP 3389 | C3 | Session approuvée et enregistrée | Maintenance à distance |
| F10 | SCADA-01, ENG-01, HIST-01 | PATCH-01 | HTTPS 443 | C5 | Fenêtre de maintenance | Correctifs validés par le constructeur |
| F11 | Hôtes de la zone opérations | PATCH-01 | NTP 123/udp | C5 | Permanent | Horodatage cohérent des journaux (cas dégradé « horloge incohérente », document 02) |
| F12 | SW-01/02 (SPAN) | IDS-01 | Copie passive | — | Permanent | Détection ; la sonde n'émet rien |

| ID | Flux explicitement interdit | Raison |
| --- | --- | --- |
| X01 | Zone IT ↔ zone opérations ou cellule, quel que soit le protocole | Un rançongiciel IT ne doit pas atteindre l'OT |
| X02 | Internet ↔ DMZ ou OT, sauf F08 | Pas d'exposition directe |
| X03 | Toute communication Modbus vers les PLC hors F01 et F02, et vers le SIS hors F03 | Le protocole du constructeur F04 est un flux de maintenance distinct |
| X04 | Toute écriture ou programmation réseau vers SIS-01 | Préserver l'indépendance de la barrière de sûreté |
| X05 | Connexion initiée par un automate | Un automate répond, il n'initie pas |
| X06 | Flux sortant de l'OT vers Internet | Pas de canal de commande ni d'exfiltration |
| X07 | Émission de IDS-01 sur le réseau OT | Collecte passive (exigence BNF03) |

**Intérêt pour la détection :** un flux absent de cette matrice est un indice fort. Il se repère avec les seules métadonnées de flux (source, destination, port), sans inspection du contenu (voir sections 10 et 11).

## 5. Méthode d'analyse des risques

Méthode qualitative inspirée de l'ISO/IEC 27005 et de l'évaluation des risques par zones et conduits de l'IEC 62443-3-2. Les risques sont évalués sur l'architecture de référence avec ses mesures de base. Le risque résiduel est estimé après application des mesures du document 08.

| Vraisemblance | Critère |
| --- | --- |
| 1 – Rare | Exige un accès physique ou des compétences et ressources avancées ; aucun chemin réseau ouvert |
| 2 – Possible | Exige de prendre pied d'abord dans la DMZ ou la zone OT |
| 3 – Probable | Technique courante, outils publics, chemin existant dans l'architecture |
| 4 – Très probable | Observé couramment, aucune mesure en place |

| Impact | Critère |
| --- | --- |
| 1 – Mineur | Pas d'effet sur le procédé |
| 2 – Modéré | Perte de données ou dégradation courte de la supervision |
| 3 – Majeur | Arrêt de ligne, lot perdu, altération du procédé |
| 4 – Critique | Atteinte à la sûreté, équipement endommagé, impact environnemental |

Le niveau de risque est le produit **vraisemblance × impact** :

| Niveau | Score |
| --- | --- |
| Faible | 1 à 3 |
| Moyen | 4 à 6 |
| Élevé | 8 à 9 |
| Critique | 12 à 16 |

## 6. Scénarios d'attaque détaillés

Les scénarios S1 à S3 développent ceux du document 02 (§7.1 à 7.3) ; les suivants les complètent. La ligne « Prototype » indique ce que le détecteur actuel peut voir. Il ne dispose que des métadonnées de flux ; ses taux de détection sont donnés en section 8.

### S1 – Reconnaissance depuis un poste transitoire

- **Chaîne :** un ordinateur de prestataire infecté est branché sur la zone opérations (T0864 *Transient Cyber Asset*). Il recense les hôtes et les ports (T0846 *Remote System Discovery*, T0840 *Network Connection Enumeration*), puis interroge l'identification des automates (T0888 *Remote System Information Discovery*).
- **Actifs :** PLC-01, PLC-02, SCADA-01.
- **Conséquence :** aucune immédiate ; préparation des scénarios S3 et S5.
- **Indices observables :** une source vers de nombreux hôtes et ports ; connexions refusées ou sans réponse.
- **Prototype :** visible dans les métadonnées de flux ; c'est le motif `scanning` du corpus.

### S2 – Déni de service sur la supervision

- **Chaîne :** inondation de SCADA-01 ou des automates (T0814 *Denial of Service*). Elle provoque une perte de vue (T0815 *Denial of View*, T0829 *Loss of View*) ou de contrôle (T0813 *Denial of Control*).
- **Actifs :** SCADA-01, PLC-01, PLC-02.
- **Conséquence :** les opérateurs ne voient plus le procédé. Les automates continuent leur cycle et SIS-01 reste la barrière ; un arrêt de ligne par précaution est probable (T0826 *Loss of Availability*).
- **Indices observables :** volume de paquets et de connexions très supérieur au profil normal.
- **Prototype :** visible ; motifs `dos` et `ddos` du corpus.

### S3 – Commande Modbus non autorisée

- **Chaîne :** depuis un poste compromis en zone opérations, l'attaquant écrit directement dans les registres de PLC-01 (T1692.001 *Command Message*). Il modifie la consigne de niveau de TK-101 (T0836 *Modify Parameter*), éventuellement après avoir désactivé l'alarme correspondante (T0878 *Alarm Suppression*). Il en résulte une manipulation du contrôle (T0831 *Manipulation of Control*).
- **Actifs :** PLC-01, IO-01, SIS-01 en dernier recours.
- **Conséquence :** débordement de la cuve, arrêté par SIS-01 ; lot perdu et arrêt de la ligne.
- **Indices observables :** nouvelle source vers le port 502 (flux interdit X03) ; codes fonction d'écriture (FC 06/16) inhabituels ; fréquence anormale de commandes.
- **Prototype :** **non détectable par le modèle.** Le corpus ne contient aucun trafic Modbus et les variables du modèle n'incluent pas le code fonction. Une règle sur la matrice des flux détecterait la source illégitime (section 10).

### S4 – Rançongiciel propagé depuis l'IT

- **Chaîne :**
  1. Hameçonnage d'un poste bureautique (T0865 *Spearphishing Attachment*).
  2. Vol d'identifiants réutilisés en zone OT (T0859 *Valid Accounts*).
  3. Rebond par un conduit mal configuré (T0886 *Remote Services*) et dépôt d'outils (T0867 *Lateral Tool Transfer*).
  4. Arrêt des services (T0881 *Service Stop*), puis chiffrement de SCADA-01 et HIST-01.
- **Actifs :** PC-IT, HIST-DMZ, SCADA-01, HIST-01, ENG-01.
- **Conséquence :** perte de supervision et de traçabilité (T0829 *Loss of View*, T0828 *Loss of Productivity and Revenue*). Même sans atteinte directe de l'OT, un arrêt de production par précaution reste probable, comme à Colonial Pipeline en 2021.
- **Indices observables :** connexions SMB ou RDP inhabituelles entre zones ; transferts de fichiers en rafale.
- **Prototype :** partiellement visible (propagation) ; le chiffrement lui-même ne se voit pas dans les flux.

### S5 – Interception entre supervision et automate

- **Chaîne :** l'attaquant s'intercale entre SCADA-01 et PLC-01 (T0830 *Adversary-in-the-Middle*). Il renvoie de fausses mesures à la supervision (T1692.002 *Reporting Message*, T0832 *Manipulation of View*) et peut modifier les commandes au passage.
- **Actifs :** SW-01/02, SCADA-01, PLC-01.
- **Conséquence :** l'opérateur voit un procédé normal alors qu'il dérive.
- **Indices observables :** changements d'association ARP ; latence ou retransmissions accrues.
- **Prototype :** partiel. L'empoisonnement ARP est une attaque de couche 2, invisible dans des flux IP ; seuls ses effets sur les flux le sont.

### S6 – Abus de l'accès distant du prestataire

- **Chaîne :**
  1. Identifiants du prestataire volés ou devinés ; mot de passe par défaut non changé sur un équipement (T1694.001 *Default Credentials*).
  2. Connexion VPN et bastion (T0822 *External Remote Services*, T0859 *Valid Accounts*).
  3. RDP vers ENG-01 (T0886 *Remote Services*).
  4. Téléversement d'un programme modifié dans PLC-01 (T0843 *Program Download*, T0889 *Modify Program*).
- **Actifs :** JUMP-01, ENG-01, PLC-01.
- **Conséquence :** comportement du procédé altéré de façon durable.
- **Indices observables :** échecs d'authentification répétés ; connexion hors horaires ; programmation hors fenêtre de maintenance.
- **Prototype :** les tentatives de mot de passe sont visibles (motif `password`). Le téléversement emprunte un flux autorisé (F04) et ne se distingue pas d'une maintenance légitime sans corrélation avec les demandes de changement.

### S7 – Neutralisation de l'automate de sécurité

- **Chaîne :** depuis ENG-01 compromis, l'attaquant change le mode de SIS-01 (T0858 *Change Operating Mode*) et télécharge une logique ou un micrologiciel modifié (T0843 *Program Download*, T1693.001 *System Firmware*). Il en résulte la perte de la fonction de sûreté (T0880 *Loss of Safety*), puis des dommages possibles combinés à S3 (T0879 *Damage to Property*). C'est le schéma de TRITON.
- **Actifs :** ENG-01, SIS-01.
- **Conséquence :** la dernière barrière disparaît ; un débordement ou un accident devient possible.
- **Indices observables :** tout trafic de programmation vers SIS-01 (flux interdit X04) ; changement de mode.
- **Prototype :** non détectable par le modèle ; détectable par une règle de flux interdit.

### S8 – Vol de données d'exploitation

- **Chaîne :** extraction des projets d'automates et des historiques (T0845 *Program Upload*, T0811 *Data from Information Repositories*) vers l'extérieur, par la DMZ ou le bastion (T0882 *Theft of Operational Information*).
- **Actifs :** ENG-01, HIST-01, HIST-DMZ.
- **Conséquence :** fuite de recettes et de savoir-faire ; préparation d'une attaque ciblée.
- **Indices observables :** volume sortant inhabituel ; destination rare.
- **Prototype :** volumes visibles, mais aucune classe correspondante dans le corpus.

### S9 – Exploitation d'une application web et porte dérobée

- **Chaîne :** injection ou XSS sur le portail web de HIST-DMZ, accessible depuis l'IT (T0819 *Exploit Public-Facing Application*). L'attaquant installe une porte dérobée qui communique par un protocole et un port courants (T0869 *Standard Application Layer Protocol*, T0885 *Commonly Used Port*).
- **Actifs :** HIST-DMZ, puis pivot vers la zone opérations.
- **Conséquence :** la DMZ est compromise ; c'est le point de départ de S4 ou S8.
- **Indices observables :** requêtes HTTP anormales ; connexions sortantes régulières (balises).
- **Prototype :** motifs `injection`, `xss` et `backdoor` du corpus.

### S10 – Support amovible infecté

- **Chaîne :** une clé USB infectée est utilisée sur ENG-01 (T0847 *Replication Through Removable Media*, schéma de Stuxnet), puis l'attaque se poursuit comme S6, étape 4.
- **Actifs :** ENG-01, puis automates.
- **Conséquence :** contournement complet de la segmentation réseau.
- **Indices observables :** aucun sur le réseau au moment de l'infection.
- **Prototype :** non détectable à l'entrée ; seuls les effets réseau ultérieurs le sont.

## 7. Registre des risques

V : vraisemblance ; I : impact ; N : niveau. Les mesures M renvoient au document 08.

| ID | Risque (scénario) | Actifs | Techniques principales | V | I | N | Mesures | V' | I' | N résiduel |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R03 | Commande Modbus non autorisée (S3) | PLC-01, PLC-02 | T1692.001, T0836, T0831 | 3 | 3 | **9 élevé** | M2.4, M4.1, M6.2, M6.3 | 1 | 3 | 3 faible |
| R04 | Rançongiciel propagé depuis l'IT (S4) | SCADA-01, HIST-01, ENG-01 | T0865, T0859, T0886, T0881 | 3 | 3 | **9 élevé** | M2.1, M3.4, M4.3, M7.1, M7.2 | 2 | 2 | 4 moyen |
| R06 | Abus de l'accès distant (S6) | JUMP-01, ENG-01, PLC-01 | T0822, T0859, T1694.001, T0843 | 3 | 3 | **9 élevé** | M3.1, M3.2, M3.3, M1.3 | 1 | 3 | 3 faible |
| R02 | Déni de service sur la supervision (S2) | SCADA-01, automates | T0814, T0815, T0813 | 2 | 3 | 6 moyen | M2.1, M7.3, M7.4 | 1 | 3 | 3 faible |
| R05 | Interception supervision ↔ automate (S5) | SW-01/02, SCADA-01 | T0830, T1692.002, T0832 | 2 | 3 | 6 moyen | M5.1, M5.2, M6.2 | 1 | 3 | 3 faible |
| R09 | Application web de la DMZ exploitée (S9) | HIST-DMZ | T0819, T0869 | 3 | 2 | 6 moyen | M4.2, M4.3, M2.5 | 1 | 2 | 2 faible |
| R10 | Support amovible infecté (S10) | ENG-01 | T0847 | 2 | 3 | 6 moyen | M4.4, M4.5 | 1 | 3 | 3 faible |
| R07 | Neutralisation du SIS (S7) | SIS-01, ENG-01 | T0858, T0843, T1693.001, T0880 | 1 | 4 | 4 moyen | M2.3, M4.1, M6.3 | 1 | 4 | 4 moyen |
| R08 | Vol de données d'exploitation (S8) | ENG-01, HIST-01 | T0845, T0811, T0882 | 2 | 2 | 4 moyen | M2.2, M3.3, M6.1 | 1 | 2 | 2 faible |
| R01 | Reconnaissance depuis un poste transitoire (S1) | Zone opérations | T0864, T0846, T0840 | 3 | 1 | 3 faible | M4.4, M5.1, M6.1 | 2 | 1 | 2 faible |

**Priorités :** R03, R04 et R06 sont les trois risques élevés. Ils ont la même cause : des protocoles sans authentification et des comptes ou chemins d'accès trop permissifs. Le risque R07 reste moyen même après traitement : son impact ne peut pas baisser, car c'est la sûreté. Il impose donc une surveillance spécifique (règle sur le flux interdit X04).

## 8. Correspondance avec ATT&CK for ICS

| Menace (document 03) | Tactiques | Techniques (ATT&CK for ICS v20) | Scénarios |
| --- | --- | --- | --- |
| Accès initial | Initial Access (TA0108) | T0822 External Remote Services · T0847 Replication Through Removable Media · T0865 Spearphishing Attachment · T0864 Transient Cyber Asset · T0819 Exploit Public-Facing Application · T0883 Internet Accessible Device | S1, S4, S6, S9, S10 |
| Reconnaissance | Discovery (TA0102) | T0846 Remote System Discovery · T0840 Network Connection Enumeration · T0888 Remote System Information Discovery · T0842 Network Sniffing | S1 |
| Mouvement latéral | Lateral Movement (TA0109) | T0886 Remote Services · T0859 Valid Accounts · T0867 Lateral Tool Transfer · T0866 Exploitation of Remote Services · T1694.001 Default Credentials | S4, S6 |
| Manipulation du contrôle | Impair Process Control (TA0106), Execution (TA0104), Impact (TA0105) | T1692.001 Command Message · T0836 Modify Parameter · T0843 Program Download · T0889 Modify Program · T0858 Change Operating Mode · T0831 Manipulation of Control | S3, S6, S7 |
| Déni de contrôle ou de vue | Inhibit Response Function (TA0107), Impact (TA0105) | T0814 Denial of Service · T0816 Device Restart/Shutdown · T0881 Service Stop · T0878 Alarm Suppression · T0813 Denial of Control · T0815 Denial of View · T0826 Loss of Availability · T0829 Loss of View | S2, S4 |
| Exfiltration | Collection (TA0100), Impact (TA0105) | T0811 Data from Information Repositories · T0845 Program Upload · T0802 Automated Collection · T0882 Theft of Operational Information | S8 |
| *Ajout :* interception | Collection (TA0100), Impact (TA0105) | T0830 Adversary-in-the-Middle · T1692.002 Reporting Message · T0832 Manipulation of View | S5 |
| *Ajout :* canal de commande | Command and Control (TA0101) | T0869 Standard Application Layer Protocol · T0885 Commonly Used Port | S9 |
| *Ajout :* atteinte à la sûreté | Inhibit Response Function (TA0107), Impact (TA0105) | T1693.001 System Firmware · T0880 Loss of Safety · T0879 Damage to Property | S7 |

ATT&CK for ICS n'a pas de tactique « Exfiltration » : le vol de données y relève de la collecte et de l'impact (T0882). Comme le rappelle le document 03, ces correspondances servent à **nommer et couvrir** les menaces ; elles ne constituent pas une attribution.

## 9. Corpus ToN_IoT et couverture de détection

Ce tableau relie chaque type du corpus à une menace analogue de la cartographie. La correspondance est codée dans `otids/threats.py` et le rapport généré donne les effectifs de chaque exécution. Les chiffres ci-dessous documentent le résultat historique. Voir [Validation et guide](09-validation-et-guide.md) pour les nouvelles expériences et la portée de leurs preuves.
- exécution `02cb8a5c1b67` du 31 octobre 2026 ;
- modèle retenu : gradient boosting, seuil 0,06 ;
- rapport généré par `scripts/train_model.py`.

| Type du corpus | Flux bruts | Après nettoyage | Menace OT correspondante | Techniques | Scénario | Visible dans les flux ? | Détection sur test |
| --- | --- | --- | --- | --- | --- | --- | --- |
| scanning | 20 000 | 7 996 | Reconnaissance | T0846, T0840 | S1 | Oui : nombreuses destinations et connexions refusées | 1 439 / 1 439 (100 %) |
| dos | 20 000 | 18 747 | Déni de service | T0814 | S2 | Oui : volume et durée anormaux | 3 601 / 3 613 (99,7 %) |
| ddos | 20 000 | 12 817 | Déni de service distribué | T0814 | S2 | Oui | 165 / 165 (100 %) |
| password | 20 000 | 16 518 | Identifiants devinés pour l'accès distant | T0859 (le *Brute Force* lui-même relève d'ATT&CK Enterprise, T1110) | S6 | Oui : connexions courtes répétées vers un service d'authentification | 1 480 / 1 482 (99,9 %) |
| injection | 20 000 | 19 796 | Exploitation d'une application web | T0819 | S9 | Partiel : le contenu de la requête n'est pas une variable | 3 611 / 3 611 (100 %) |
| xss | 20 000 | 8 626 | Exploitation d'une application web | T0819 | S9 | Partiel | 3 318 / 3 319 (99,97 %) |
| mitm | 1 043 | 1 008 | Interception | T0830 | S5 | Partiel : effets sur les flux IP seulement | 64 / 66 (97,0 %) |
| backdoor | 20 000 | 2 557 | Porte dérobée, canal de commande | T0869, T0885 | S9 | Partiel | 0 / 5 : effectif trop faible pour conclure |
| ransomware | 20 000 | 1 414 | Rançongiciel | T0881, T0828 | S4 | Partiel : propagation visible, chiffrement non | Absent du test (paires d'hôtes affectées à train et validation) |
| normal | 50 000 | 24 305 | — | — | — | — | 2 169 fausses alertes sur 5 684 flux (38,2 %) |

**Limite principale :** ToN_IoT est un corpus IoT/IIoT dont les services sont des services IT (dns, http, ftp, ssl, smb). On y compte :
- **aucun flux vers le port 502** (Modbus) ;
- 13 flux vers le port 20000, associé à DNP3. Ce comptage ne confirme pas le protocole applicatif ;
- aucun vers le port 4840 (OPC UA).

Les taux historiques portent sur des événements de type IT dans un laboratoire IIoT. Dans la simulation tabulaire, S1 et S2 exercent des écarts de métadonnées. S3 et S7 exercent une règle sur le contexte observé, avec les actifs et l'opération fournis par la simulation. R04, R06 et S10 restent hors de la preuve directe. Aucun trafic ni procédé réel n'est utilisé.

## 10. Angles morts des métadonnées de flux

Le document 01 pose la question : « Quelles attaques sont invisibles si seules les métadonnées de flux sont conservées ? » Réponse pour cette architecture :

| Angle mort | Scénarios | Pourquoi | Compensation possible |
| --- | --- | --- | --- |
| Commande légitime dans sa forme, malveillante dans son contenu | S3 | Même source, même port, même volume qu'une commande normale | Inspection Modbus (code fonction, registre, valeur), par exemple l'analyseur Modbus de Zeek ; contrôle de cohérence avec le procédé |
| Programme téléversé par le chemin autorisé | S6, S7 | Le flux F04 est identique à une maintenance | Corrélation avec les demandes de changement ; alerte sur toute programmation hors fenêtre |
| Fausses valeurs remontées à la supervision | S5 | Le volume ne change pas | Comparaison avec des mesures redondantes ou un modèle physique du procédé |
| Attaques de couche 2 (ARP) | S5 | Ce ne sont pas des flux IP | Inspection ARP dynamique sur les commutateurs, journal des tables ARP |
| Support amovible | S10 | Aucun trafic réseau | Contrôle des ports USB, station de décontamination |
| Attaque lente et à faible volume | S6, S8 | Se confond avec le trafic normal | Règles sur les flux hors matrice ; profils par actif |

La compensation la plus simple, et la plus utile pour le prototype, est une **règle sur la matrice des flux** de la section 4. Elle ne demande aucune inspection du contenu et couvre la source illégitime de S3, le flux X04 de S7 et les connexions IT → OT de S4.

## 11. Conséquences pour le prototype

Ces propositions ne sont **pas implémentées**. Elles sont destinées à l'intégration (API, stockage et tableau de bord).

1. **Gravité selon la criticité de l'actif.** La règle métier 3 du document 02 combine score et criticité de l'actif. Aujourd'hui, `otids/store.py` calcule la gravité à partir du score seul (`high` si score ≥ 0,9). Proposition, une fois chaque adresse rattachée à un actif de la section 3 :

   | Score \ criticité de la destination | 1 | 2 | 3 | 4 |
   | --- | --- | --- | --- | --- |
   | seuil ≤ score < 0,9 | low | medium | medium | high |
   | score ≥ 0,9 | medium | high | high | critical |

   Les valeurs reprennent l'énumération de gravité du document 06 (`low`, `medium`, `high`, `critical`). Les adresses du corpus ToN_IoT ne correspondent pas à cet inventaire : la règle ne peut être démontrée que sur un rejeu dont les adresses sont réattribuées aux actifs.
2. **Règle hybride sur la matrice des flux** (document 03, §5.4). Tout flux absent de F01 à F12 produit une alerte « flux hors matrice ». Contrairement au score du modèle, une telle alerte peut recevoir une technique ATT&CK justifiable (exigence BF16) :
   - nouvelle source vers le port 502 : T1692.001 candidate ;
   - nombreuses destinations depuis une même source : T0846 ;
   - trafic de programmation vers SIS-01 : T0843.
3. **Contexte d'alerte.** Afficher le nom de l'actif, sa zone et sa criticité à côté de l'adresse pseudonymisée.

## 12. Références

- MITRE ATT&CK for ICS, version v20 : <https://attack.mitre.org/matrices/ics/> (consulté le 31 octobre 2026).
- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security*.
- ISA/IEC 62443-3-2 (évaluation des risques par zones et conduits) et 62443-3-3 (exigences de sécurité système).
- ISO/IEC 27005, gestion des risques liés à la sécurité de l'information.
- ToN_IoT, UNSW Canberra : provenance et citations dans [dataset-source.json](../evidence/dataset-source.json).
- Documents 01 à 06 du projet, dans [week 1/](../week%201/).
