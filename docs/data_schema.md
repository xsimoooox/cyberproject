# Schéma des Données — Ransomware Behavior Detection

Ce document spécifie les schémas précis des deux niveaux de données traités par le pipeline :
1. `events.csv` (niveau événement unitaire)
2. `windows.csv` (niveau agrégé par fenêtre temporelle)

---

## 1. Origine des Données & Typologie des Champs

Pour respecter la rigueur méthodologique, chaque colonne est classée selon sa source :
- **RÉEL** : Champ pouvant être directement extrait d'une télémétrie système réelle (ex: Microsoft Sysmon Event ID 11 FileCreate, Event ID 23 FileDelete, Event ID 1 ProcessCreate).
- **DÉRIVÉ** : Champ calculable de façon déterministe par agrégation mathématique ou temporelle à partir d'autres champs.
- **SIMULÉ** : Champ présent uniquement dans notre dataset synthétique à des fins pédagogiques, de vérité terrain ou d'émulation (non présent tel quel en production Sysmon brute).

---

## 2. Table 1 : `events.csv` (Niveau Événement)

Chaque ligne représente une opération unitaire sur le système de fichiers.

| Nom du champ | Type Python / Pandas | Catégorie d'origine | Description | Valeurs possibles / Contraintes |
| :--- | :--- | :--- | :--- | :--- |
| `event_id` | `str` | SIMULÉ | Identifiant unique de l'événement | Préfixe `evt_` suivi de 8 chiffres (ex: `evt_00000001`) |
| `timestamp` | `str` (ISO-8601 UTC) | RÉEL | Horodatage précis de l'opération en temps universel coordonné | Format `YYYY-MM-DDTHH:MM:SSZ` |
| `scenario_id` | `str` | SIMULÉ | Identifiant du scénario de simulation parent | Format `SCN_xxx` (ex: `SCN_001`) |
| `session_id` | `str` | SIMULÉ | Identifiant de session d'exécution du scénario | Format `SES_SCN_xxx_yy` |
| `process_name` | `str` | RÉEL | Nom du binaire exécutable à l'origine de l'action | Ex: `word.exe`, `python.exe`, `backup_agent.exe` |
| `process_id` | `int` | RÉEL | Identifiant système du processus (PID) | Entier strictement positif (ex: `4096`) |
| `event_type` | `str` | RÉEL | Nature de l'opération sur le système de fichiers | `file_create`, `file_write`, `file_rename`, `file_delete` |
| `extension_before` | `str` | RÉEL | Extension du fichier avant l'opération | Ex: `.docx`, `.pdf`, `.txt`, ou `"none"` si création |
| `extension_after` | `str` | RÉEL | Extension du fichier après l'opération | Ex: `.docx`, `.locked`, `.crypto`, ou `"none"` si suppression |
| `write_ops` | `int` | SIMULÉ | Nombre d'opérations d'écriture physiques élémentaires associées | Entier $\ge 0$ |
| `label` | `int` | SIMULÉ | Vérité terrain binaire pour l'événement unitaire | `0` (bénin / normal), `1` (suspect) |
| `activity_type` | `str` | SIMULÉ | Profil comportemental global de l'activité simulée | `normal`, `batch_legit`, `ambiguous`, `ransomware_like` |

### Exemple de lignes `events.csv`
```csv
event_id,timestamp,scenario_id,session_id,process_name,process_id,event_type,extension_before,extension_after,write_ops,label,activity_type
evt_00000001,2026-10-26T14:00:01Z,SCN_001,SES_SCN_001_01,word.exe,1240,file_write,.docx,.docx,2,0,normal
evt_00000002,2026-10-26T14:00:03Z,SCN_001,SES_SCN_001_01,word.exe,1240,file_write,.docx,.docx,1,0,normal
evt_00000045,2026-10-26T14:15:10Z,SCN_026,SES_SCN_026_01,sync_agent.exe,5120,file_rename,.pdf,.locked,14,1,ransomware_like
evt_00000046,2026-10-26T14:15:11Z,SCN_026,SES_SCN_026_01,sync_agent.exe,5120,file_write,.locked,.locked,30,1,ransomware_like
```

---

## 3. Table 2 : `windows.csv` (Niveau Agrégé par Fenêtre)

Chaque ligne représente une synthèse d'activité pour un triplet `(scenario_id, session_id, process_id)` sur une tranche temporelle de durée fixe (défaut : 10 secondes).

| Nom du champ | Type | Catégorie | Description |
| :--- | :--- | :--- | :--- |
| `scenario_id` | `str` | SIMULÉ | Identifiant du scénario parent |
| `session_id` | `str` | SIMULÉ | Identifiant de la session |
| `process_id` | `int` | RÉEL | PID du processus observé |
| `process_name` | `str` | RÉEL | Nom du processus |
| `window_start` | `str` (ISO-8601 UTC) | DÉRIVÉ | Horodatage de début de la fenêtre |
| `window_seconds` | `int` | DÉRIVÉ | Durée de la fenêtre (fixée par défaut à 10s) |
| `files_modified` | `int` | DÉRIVÉ | Nombre de fichiers distincts touchés pendant la fenêtre |
| `write_count` | `int` | DÉRIVÉ | Somme des opérations d'écriture (`write_ops`) dans la fenêtre |
| `extension_change_count` | `int` | DÉRIVÉ | Nombre d'opérations où `extension_before != extension_after` |
| `unique_extensions` | `int` | DÉRIVÉ | Nombre d'extensions distinctes impliquées |
| `write_rate` | `float` | DÉRIVÉ | `write_count / window_seconds` |
| `ext_change_ratio` | `float` | DÉRIVÉ | `extension_change_count / max(files_modified, 1)` |
| `files_modified_delta` | `int` | DÉRIVÉ | Différence de `files_modified` avec la fenêtre précédente du même processus |
| `label` | `int` | SIMULÉ | `1` si au moins un événement de la fenêtre a `label == 1`, sinon `0` |
| `activity_type` | `str` | SIMULÉ | Profil de l'activité du scénario correspondant |

---

## 4. Cloisonnement Strict des Variables pour le Machine Learning

Afin d'éviter tout surapprentissage (overfitting) ou fuite d'informations (data leakage), des règles d'inclusion strictes sont définies :

### ✅ Features AUTORISÉES pour les modèles
Seules ces 7 variables numériques dérivées du comportement temporel sont injectées dans les modèles d'apprentissage :
1. `files_modified`
2. `write_count`
3. `extension_change_count`
4. `unique_extensions`
5. `write_rate`
6. `ext_change_ratio`
7. `files_modified_delta`

### ❌ Colonnes STRICTEMENT INTERDITES comme features
Ces colonnes ne doivent **en aucun cas** figurer dans la matrice $X$ fournie aux algorithmes :
- `label` (cible de vérité terrain à prédire)
- `activity_type` (métadonnée de simulation)
- `scenario_id` (identifiant expérimental)
- `session_id` (identifiant de session)
- `process_name` (évite qu'un modèle n'apprenne simplement par cœur un nom d'exécutable)
- `process_id` (identifiant éphémère du système d'exploitation)
- `window_start`, `window_seconds` (horodatages absolus et constante de fenêtrage)
