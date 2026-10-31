# Personne 1 — Comprendre l'atelier et ses risques

[Ouvrir la version HTML](index.html)

## Notre objectif

Nous sommes des étudiants en IA et science des données. Cette partie donne **le contexte industriel** nécessaire à notre projet : ce qui se passe dans un atelier, quelles communications sont importantes et ce que pourrait signifier une activité réseau suspecte. Nous utilisons une **ligne de remplissage fictive** comme exemple. Nous ne réalisons pas l'audit de sécurité d'une usine réelle.

## 1. Comment fonctionne la ligne

Une cuve contient un liquide. Un **capteur** mesure son niveau. Un **automate (PLC)** lit cette mesure et commande une **pompe** et une **vanne** pour remplir des contenants. L'opérateur surveille les mesures et les alarmes sur un écran **SCADA/HMI** et peut ajuster la conduite de la ligne.

Le cycle normal est simple : **mesure du capteur → décision du PLC → action de la pompe ou de la vanne → affichage pour l'opérateur**. Le même cycle se répète pendant la production.

```mermaid
flowchart TB
    IT["Réseau de l'entreprise (IT)"] --> F1["Pare-feu"]
    F1 --> DMZ["DMZ : zone d'échange"]
    DMZ --> F2["Pare-feu"]
    F2 --> HMI["SCADA / HMI : écran de supervision"]
    HMI <--> PLC["PLC : automate de commande"]
    CAP["Capteur : niveau de la cuve"] --> PLC
    PLC --> ACT["Actionneurs : pompe et vanne"]
```

Le réseau **IT** sert aux activités classiques de l'entreprise. La **DMZ** est une zone intermédiaire pour les échanges nécessaires avec l'atelier. Les **pare-feu** limitent les communications entre les zones. Le réseau **OT** regroupe la supervision et les équipements qui pilotent le procédé. Les flèches représentent le fonctionnement général, pas des connexions ouvertes à tous.

| Élément | Pourquoi il compte |
| --- | --- |
| SCADA/HMI | L'opérateur doit voir des informations fiables et pouvoir suivre la production. |
| PLC | Il prend les décisions de commande qui font fonctionner la ligne. |
| Capteur | Sa mesure indique au PLC si la cuve est trop pleine ou trop vide. |
| Pompe et vanne | Elles agissent physiquement sur le remplissage. |
| DMZ et pare-feu | Ils évitent qu'un ordinateur de bureau communique librement avec les équipements de l'atelier. |

## 2. Qu'est-ce qui pourrait mal se passer ?

| Situation possible | Ce qui se passe dans la ligne |
| --- | --- |
| Un ordinateur cherche tous les équipements du réseau OT (**scan**). | Il découvre des cibles possibles ; la production n'est pas encore modifiée. |
| Un compte d'opérateur est volé. | Une personne non autorisée peut essayer d'utiliser l'écran de supervision. |
| Une commande envoyée au PLC est modifiée. | La pompe ou la vanne peut agir au mauvais moment. |
| La supervision reçoit trop de trafic (**déni de service**). | L'opérateur peut perdre temporairement la vue sur la ligne. |
| Une mesure affichée est fausse. | L'opérateur peut croire que le niveau de la cuve est normal alors qu'il ne l'est pas. |
| Un logiciel malveillant passe du réseau IT vers l'OT. | Des postes de supervision peuvent devenir indisponibles. |

## 3. Carte simple des risques

Les niveaux ci-dessous sont **illustratifs** : « élevé » signifie que l'effet possible sur la production est important ; « moyen » signifie une perturbation ou une perte de visibilité ; « faible » signifie surtout une préparation d'attaque, sans effet immédiat. Ils ne sont pas des mesures calculées sur une usine.

| À protéger | Menace | Conséquence | Niveau |
| --- | --- | --- | --- |
| PLC, pompe et vanne | Commande modifiée | Production arrêtée ou remplissage incorrect | Élevé |
| SCADA/HMI | Compte volé | Utilisation sans autorisation | Élevé |
| Supervision | Déni de service | Perte temporaire de visibilité | Moyen |
| Mesures du capteur | Valeur falsifiée | Mauvaise décision de l'opérateur | Moyen |
| Réseau OT | Scan | Découverte des équipements | Faible |
| Frontière IT/OT | Propagation d'un logiciel malveillant | Perturbation de plusieurs postes OT | Élevé |

## 4. Lien avec notre travail en IA

Notre équipe analyse un **jeu de données public de flux réseau ToN_IoT** pour repérer des comportements suspects. Ce jeu de données **ne provient pas de la ligne de remplissage du schéma**. Un scan détecté peut suggérer une recherche de cibles comme les PLC ; il ne prouve pas qu'un automate a été attaqué. Personne 1 fournit cette interprétation et les priorités à surveiller. La préparation des données, l'entraînement et la sélection du modèle sont des travaux séparés.

La [cartographie détaillée déjà présente dans le projet](../../docs/07-cartographie-des-menaces.md) reste disponible si davantage de précision est demandée.
