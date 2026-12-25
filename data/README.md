# Répertoire des Données — Dataset Synthétique

> ⚠️ **AVERTISSEMENT MAJEUR : DONNÉES 100% SYNTHÉTIQUES**
>
> Les fichiers de journaux d'événements contenus ou générés dans ce répertoire (`events.csv`, `windows.csv`) sont **entièrement synthétiques**.
> Ils ne constituent **en aucun cas une télémétrie issue d'une machine de production réelle**, ni la trace d'un véritable binaire malveillant exécuté sur un système d'information.
>
> Ce jeu de données est généré par simulation statistique déterministe via `src/data_generator.py` dans un cadre académique strictement défensif.

---

## 1. Description du Fichier `events.csv`

Ce fichier consigne la suite chronologique d'événements d'opérations sur les fichiers.

### Origine et Distinction des Champs :
- **RÉELS** (analogie directe avec les champs capturés par Microsoft Sysmon) :
  - `timestamp` : Horodatage UTC (ex: `2026-10-26T14:00:01Z`)
  - `process_name` : Nom du binaire exécutable (ex: `winword.exe`)
  - `process_id` : Identifiant du processus (PID)
  - `event_type` : Type d'événement (`file_create`, `file_write`, `file_rename`, `file_delete`)
  - `extension_before` : Extension avant l'opération (ex: `.docx`)
  - `extension_after` : Extension après l'opération (ex: `.locked`)
- **DÉRIVÉS** :
  - Calculables via agrégations temporelles dans `windows.csv`.
- **SIMULÉS** (propres au cadre d'expérimentation synthétique) :
  - `event_id` : Identifiant synthétique unique
  - `scenario_id` : Scénario générateur (ex: `SCN_NORM_001`, `SCN_RW_001`)
  - `session_id` : Identifiant de session
  - `write_ops` : Approximation simulée du nombre d'opérations physiques I/O
  - `label` : Vérité terrain binaire (`0` = sain/bénin, `1` = suspect)
  - `activity_type` : Catégorie d'activité (`normal`, `batch_legit`, `ambiguous`, `ransomware_like`)

---

## 2. Reproduction du Dataset

Pour régénérer à l'identique le jeu de données officiel avec la graine de référence :
```bash
python -m src.data_generator --config configs/scenarios.yaml --seed 42 --output data/events.csv
```
La reproductibilité stricte garantit que deux exécutions avec la même graine produisent un fichier `events.csv` strictement identique au bit près.
