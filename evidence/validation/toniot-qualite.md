# Rapport d'exploration des données : train_test_network.csv

Généré automatiquement le 2026-11-22 · SHA-256 `26ddc513552de36de6428b2e578efaed2b57504c716dfba847cc0109a64e1974`

## 1. Vue d'ensemble

- 211 043 flux, 44 colonnes (17 numériques, 27 catégorielles).

- 20 569 lignes strictement dupliquées ; 106 846 lignes dont les variables du modèle répètent une ligne précédente.

## 2. Classes et déséquilibre

| Classe | Flux | Part |
|---|---|---|
| normal | 50 000 | 23,7 % |
| attaque | 161 043 | 76,3 % |

Rapport majoritaire/minoritaire : 3,22. Les attaques sont donc majoritaires dans ce corpus de laboratoire, à l'inverse d'un réseau OT réel où elles sont rares : l'accuracy seule ne suffit pas et le taux de faux positifs doit être suivi.

| Type | Flux | Part |
|---|---|---|
| normal | 50 000 | 23,7 % |
| backdoor | 20 000 | 9,5 % |
| ddos | 20 000 | 9,5 % |
| dos | 20 000 | 9,5 % |
| injection | 20 000 | 9,5 % |
| password | 20 000 | 9,5 % |
| ransomware | 20 000 | 9,5 % |
| scanning | 20 000 | 9,5 % |
| xss | 20 000 | 9,5 % |
| mitm | 1 043 | 0,5 % |

## 3. Valeurs manquantes

Zeek écrit `-` lorsqu'un champ n'est pas renseigné pour une connexion ; ces marqueurs sont comptés avec les valeurs vides.

| Colonne | Vides | Marqueurs « - » | Part non renseignée |
|---|---|---|---|
| service | 0 | 132 032 | 62,6 % |
| dns_query | 0 | 176 198 | 83,5 % |
| dns_AA | 0 | 176 030 | 83,4 % |
| dns_RD | 0 | 176 030 | 83,4 % |
| dns_RA | 0 | 176 030 | 83,4 % |
| dns_rejected | 0 | 176 030 | 83,4 % |
| ssl_version | 0 | 210 642 | 99,8 % |
| ssl_cipher | 0 | 210 642 | 99,8 % |
| ssl_resumed | 0 | 210 642 | 99,8 % |
| ssl_established | 0 | 210 642 | 99,8 % |
| ssl_subject | 0 | 211 032 | 100,0 % |
| ssl_issuer | 0 | 211 032 | 100,0 % |
| http_trans_depth | 0 | 210 740 | 99,9 % |
| http_method | 0 | 210 756 | 99,9 % |
| http_uri | 0 | 210 756 | 99,9 % |
| http_version | 0 | 210 745 | 99,9 % |
| http_user_agent | 0 | 210 756 | 99,9 % |
| http_orig_mime_types | 0 | 211 027 | 100,0 % |
| http_resp_mime_types | 0 | 210 839 | 99,9 % |
| weird_name | 0 | 210 687 | 99,8 % |
| weird_addl | 0 | 210 886 | 99,9 % |
| weird_notice | 0 | 210 687 | 99,8 % |

Décision : les variables du modèle ne tolèrent aucune valeur vide (import refusé avec la ligne fautive). Pour `service`, `-` signifie « service non identifié » : c'est une catégorie légitime, conservée telle quelle.

## 4. Colonnes : type, rôle et décision

| Colonne | Type | Distinctes | Non renseignée | Rôle | Motif |
|---|---|---|---|---|---|
| src_ip | catégorielle | 51 | 0,0 % | séparation | Sert uniquement à grouper les paires d'hôtes pour le découpage ; mémorisable, donc exclue. |
| src_port | numérique | 26 628 | 0,0 % | exclue | Port source éphémère choisi par le client : peu informatif et propre au banc d'essai. |
| dst_ip | catégorielle | 753 | 0,0 % | séparation | Sert uniquement à grouper les paires d'hôtes pour le découpage ; mémorisable, donc exclue. |
| dst_port | numérique | 2 039 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| proto | catégorielle | 3 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| service | catégorielle | 9 | 62,6 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| duration | numérique | 68 570 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| src_bytes | numérique | 2 199 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| dst_bytes | numérique | 2 338 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| conn_state | catégorielle | 13 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| missed_bytes | numérique | 694 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| src_pkts | numérique | 274 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| src_ip_bytes | numérique | 3 648 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| dst_pkts | numérique | 203 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| dst_ip_bytes | numérique | 3 304 | 0,0 % | variable | Métadonnée de flux du contrat ton-flow-v1. |
| dns_query | catégorielle | 726 | 83,5 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| dns_qclass | numérique | 3 | 0,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| dns_qtype | numérique | 12 | 0,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| dns_rcode | numérique | 4 | 0,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| dns_AA | catégorielle | 3 | 83,4 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| dns_RD | catégorielle | 3 | 83,4 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| dns_RA | catégorielle | 3 | 83,4 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| dns_rejected | catégorielle | 3 | 83,4 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| ssl_version | catégorielle | 4 | 99,8 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| ssl_cipher | catégorielle | 6 | 99,8 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| ssl_resumed | catégorielle | 3 | 99,8 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| ssl_established | catégorielle | 3 | 99,8 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| ssl_subject | catégorielle | 6 | 100,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| ssl_issuer | catégorielle | 5 | 100,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_trans_depth | catégorielle | 11 | 99,9 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_method | catégorielle | 4 | 99,9 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_uri | catégorielle | 86 | 99,9 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_version | catégorielle | 2 | 99,9 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_request_body_len | numérique | 6 | 0,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_response_body_len | numérique | 75 | 0,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_status_code | numérique | 8 | 0,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_user_agent | catégorielle | 35 | 99,9 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_orig_mime_types | catégorielle | 3 | 100,0 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| http_resp_mime_types | catégorielle | 10 | 99,9 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| weird_name | catégorielle | 11 | 99,8 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| weird_addl | catégorielle | 3 | 99,9 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| weird_notice | catégorielle | 2 | 99,8 % | exclue | Champ applicatif Zeek, renseigné pour un seul protocole ; hors contrat de flux (étude OT/IT, §3). |
| label | numérique | 2 | 0,0 % | cible | Vérité terrain : label binaire et catégorie d'attaque. Jamais une entrée du modèle. |
| type | catégorielle | 10 | 0,0 % | cible | Vérité terrain : label binaire et catégorie d'attaque. Jamais une entrée du modèle. |

Colonnes inutiles (constantes ou non renseignées à 95 % ou plus) : `ssl_version`, `ssl_cipher`, `ssl_resumed`, `ssl_established`, `ssl_subject`, `ssl_issuer`, `http_trans_depth`, `http_method`, `http_uri`, `http_version`, `http_user_agent`, `http_orig_mime_types`, `http_resp_mime_types`, `weird_name`, `weird_addl`, `weird_notice`.

## 5. Distribution des variables numériques retenues

| Variable | Min | Médiane | 99e centile | Max | Asymétrie |
|---|---|---|---|---|---|
| duration | 0,00 | 0,00 | 117,90 | 93517 | 155,9 |
| src_bytes | 0,00 | 0,00 | 3016,00 | 3890855126 | 101,4 |
| dst_bytes | 0,00 | 0,00 | 12183,00 | 3913853482 | 113,9 |
| missed_bytes | 0,00 | 0,00 | 1,00 | 1854527046 | 252,7 |
| src_pkts | 0,00 | 1,00 | 120,00 | 24623 | 134,8 |
| src_ip_bytes | 0,00 | 82,00 | 4800,00 | 6522626 | 165,7 |
| dst_pkts | 0,00 | 1,00 | 12,00 | 121942 | 291,1 |
| dst_ip_bytes | 0,00 | 40,00 | 12815,00 | 86395523 | 444,7 |
| dst_port | 0,00 | 80,00 | 51782,00 | 65467 | 4,1 |

Les compteurs d'octets et de paquets ont des queues très longues : le pipeline applique `log1p` avant l'apprentissage, et une standardisation pour le modèle linéaire.

## 6. Profil médian par type de trafic

| Type | duration | src_bytes | dst_bytes | src_pkts | dst_pkts | dst_port |
|---|---|---|---|---|---|---|
| backdoor | 0,00 | 0,00 | 0,00 | 1,00 | 1,00 | 8080,00 |
| ddos | 0,00 | 0,00 | 0,00 | 2,00 | 1,00 | 80,00 |
| dos | 0,00 | 0,00 | 0,00 | 1,00 | 1,00 | 53,00 |
| injection | 0,25 | 256,00 | 2153,00 | 5,00 | 6,00 | 80,00 |
| mitm | 0,06 | 94,00 | 436,00 | 4,00 | 2,00 | 53,00 |
| normal | 0,00 | 0,00 | 0,00 | 2,00 | 0,00 | 443,00 |
| password | 0,00 | 155,00 | 651,00 | 5,00 | 5,00 | 80,00 |
| ransomware | 0,00 | 0,00 | 0,00 | 1,00 | 0,00 | 445,00 |
| scanning | 0,00 | 0,00 | 0,00 | 1,00 | 0,00 | 3261,00 |
| xss | 0,00 | 0,00 | 0,00 | 1,00 | 0,00 | 80,00 |

| Type | proto | service | conn_state |
|---|---|---|---|
| backdoor | tcp | - | REJ |
| ddos | tcp | - | S1 |
| dos | tcp | - | REJ |
| injection | tcp | http | SF |
| mitm | udp | dns | SF |
| normal | udp | dns | S0 |
| password | tcp | http | SF |
| ransomware | tcp | - | OTH |
| scanning | tcp | - | S0 |
| xss | tcp | - | SH |

## 7. Import et préparation

| Étape | Résultat |
|---|---|
| Lignes lues | 211 043 |
| Nettoyage dépendant du label | Après la séparation, dans les lignes d'entraînement uniquement |
| Lignes conservées | 211 043 |
| Paires d'hôtes (groupes de séparation) | 1 004 |
| Encodage | One-hot de proto, service, conn_state ; catégorie inconnue acceptée à l'inférence |
| Découpage | Par paires d'hôtes 60/20/20. Les vecteurs des réserves sont purgés de l'entraînement. |

Limite : Ce CSV ne contient pas d'horodatage : séparation par paire d'hôtes, sans validation temporelle. Les IP ne sont pas des variables du modèle.

## 8. Protocoles industriels et indices par port

| Port de destination (protocole associé) | Flux |
|---|---|
| Modbus/TCP (502) | 0 |
| DNP3 (20000) | 13 |
| OPC UA (4840) | 0 |
| EtherNet/IP (44818) | 0 |
| S7comm (102) | 0 |

La présence d'un port donne un indice. Les scénarios S3 et S7 nécessitent une observation spécifique des communications.
