# Spécification des Exigences — Ransomware Behavior Detection

Ce document spécifie les exigences fonctionnelles et non fonctionnelles du projet ainsi que son périmètre strict.

---

## 1. Contexte & Objectifs du Projet

Le projet **Ransomware Behavior Detection** est un prototype académique défensif destiné à former des analystes et des étudiants en cybersécurité à la détection comportementale d'anomalies système. 

Contrairement aux approches traditionnelles reposant sur les signatures statiques de fichiers binaires (hachages SHA-256, motifs YARA), ce projet analyse des séries temporelles d'événements liés aux opérations de fichiers (création, écriture, renommage, suppression) pour identifier des schémas suspects caractéristiques de processus malveillants.

---

## 2. Exigences Fonctionnelles (EF)

| Identifiant | Intitulé | Description détaillée |
| :--- | :--- | :--- |
| **EF-01** | Génération synthétique paramétrable | Produire un jeu de journaux d'événements système (`events.csv`) via une configuration YAML exhaustive (~40 scénarios), déterministe et reproductible via une graine (`seed`). |
| **EF-02** | Ingestion & validation des logs | Charger des fichiers CSV ou JSON et valider leur conformité (schéma strict, types de données, horodatages UTC, intégrité des valeurs, absence de doublons d'identifiants). |
| **EF-03** | Agrégation en fenêtres temporelles | Regrouper les événements élémentaires par fenêtre temporelle coulissante ou fixe (défaut : 10 secondes) par session et processus afin de calculer des métriques d'activité (`windows.csv`). |
| **EF-04** | Ingénierie de caractéristiques (Features) | Extraire 7 variables autorisées : `files_modified`, `write_count`, `extension_change_count`, `unique_extensions`, `write_rate`, `ext_change_ratio`, `files_modified_delta`. |
| **EF-05** | Découpage par scénario | Partitionner les données en jeux d'entraînement, validation et test **exclusivement au niveau du scénario** (`scenario_id`), empêchant toute fuite de données entre fenêtres d'un même processus. |
| **EF-06** | Modélisation non supervisée & supervisée | Implémenter un modèle non supervisé (Isolation Forest) et un modèle supervisé de référence (Random Forest) entraînés uniquement sur les caractéristiques autorisées. |
| **EF-07** | Moteur d'alerte explicable à 3 états | Classer chaque fenêtre observée selon trois états : **Normal**, **Anormal**, ou **À investiguer**, en fournissant les facteurs explicatifs prédominants (features contributrices). |
| **EF-08** | Tableau de bord de visualisation | Fournir une interface graphique Streamlit affichant la chronologie des événements, la répartition des scores d'anomalie, et le détail investigatif des alertes. |

---

## 3. Exigences Non Fonctionnelles (ENF)

| Identifiant | Domaine | Description |
| :--- | :--- | :--- |
| **ENF-01** | **Sécurité & Éthique** | **Zéro exécution de malware** : aucun chiffrement ni altération de vrais fichiers sur le système hôte. Les comportements suspects existent exclusivement sous forme de logs simulés. |
| **ENF-02** | **Mode Lecture Seule** | Le système ne déclenche aucune action automatique d'éradication ou de blocage de processus (pas d'EDR actif, pas de `taskkill`). Il produit uniquement des diagnostics. |
| **ENF-03** | **Reproductibilité** | Tout composant stochastique (générateur de données, partitionnement, initialisation des modèles) doit accepter une graine fixe (`seed`) produisant des résultats bit-à-bit identiques. |
| **ENF-04** | **Explicabilité** | Une anomalie ne doit jamais être une boîte noire : chaque alerte doit être accompagnée des métriques suspectes ayant dépassé les seuils de référence. |
| **ENF-05** | **Performance** | L'ingestion, le fenêtrage et le calcul de score pour un jeu de 50 000 événements doivent s'exécuter en moins de 30 secondes sur un processeur grand public standard. |
| **ENF-06** | **Qualité de code** | Code Python 3.10+ documenté, typé statiquement via `typing`, testé unitairement par `pytest` avec couverture documentée. |

---

## 4. Hors Périmètre (Exclusions Claires)

Les éléments suivants sont **explicitement exclus** du périmètre de ce prototype académique :
1. **Exécution de véritables ransomwares ou codes malveillants** (WannaCry, LockBit, etc.).
2. **Interception d'appels système en temps réel au niveau noyau** (driver de filtre de minifiltre de système de fichiers Windows, eBPF Linux).
3. **Analyse statique de binaires** (désassemblage, décompilation, entropie de code binaire, signatures PE).
4. **Analyse de trafic réseau** (détection de canaux C2 / Command and Control, exfiltration DNS).
5. **Actions de remédiation automatisées** (isolation réseau de la machine, arrêt forcé de processus, restauration automatique de clichés instantanés VSS).
6. **Collecte Sysmon en production** : Sysmon pourra être introduit uniquement ultérieurement, dans une machine virtuelle dédiée et contrôlée.
