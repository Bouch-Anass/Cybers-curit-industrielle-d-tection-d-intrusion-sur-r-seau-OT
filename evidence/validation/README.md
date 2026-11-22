# Preuves locales du projet 6

Le [guide de validation](../../docs/09-validation-et-guide.md) donne les commandes de reconstruction et le parcours de triage. Le [manifeste](manifest.json) réunit les SHA-256 des preuves et de l'instantané logiciel. Les identifiants, métriques, empreintes et versions des deux exports figurent dans [les exécutions](executions.json).

| Vérification | Preuve |
| --- | --- |
| Corpus ToN_IoT et détection rétrospective | [Qualité des données](toniot-qualite.md), [rapport](toniot-evaluation.md), [partitions](toniot-partitions.json) |
| Transfert du modèle ToN_IoT aux flux PLC simulés | [Résultats du transfert](toniot-prospective.json) |
| Modèle OT et règle de conduit | [Rapport](simulation-evaluation.md), [partitions](simulation-partitions.json), [résultats prospectifs](simulation-prospective.json) |
| Démarrage, tests nominaux, persistance et latence | [Vérification HTTP Windows](demo/demo-verification.json), [Vérification HTTP Ubuntu](linux/demo-verification.json), [session](demo/session.json), [triage](demo/triage.json) |
| Parcours du tableau de bord | [Évaluation](screenshots/01-evaluation-ot.png), [triage d'un écart](screenshots/02-triage-ot.png) |
| Tests automatisés | [Windows](tests-windows.xml), [Ubuntu](tests-linux.xml) |

Les exports du modèle sont reconstruits sous `artifacts/`. Les [preuves historiques](../../livrables/personne-3/preuves/) correspondent à l'exécution du 2 novembre.
