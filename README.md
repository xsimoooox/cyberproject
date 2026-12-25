# 🛡️ Ransomware Behavior Detection — Manuel Complet & Rapport Technique

> ⚠️ **AVERTISSEMENT ÉTHIQUE, LÉGAL ET SÉCURITÉ**
> Ce projet est un prototype académique à vocation **exclusivement défensive**.
> - **Aucun ransomware n'est créé, compilé, simulé ou exécuté.**
> - **Aucun fichier réel n'est chiffré, altéré ou supprimé sur la machine hôte.**
> - Le système fonctionne en **lecture seule** : il analyse des journaux d'événements synthétiques et produit des alertes explicables, **sans jamais bloquer ni terminer de processus automatiquement**.
> - Une alerte n'est **jamais une preuve d'attaque confirmée**, mais un signal gradué d'aide à la décision : `⚪ En attente`, `✅ Normale`, `🟡 Anormale (surveillée)` ou `🔴 À investiguer`.

---

## 📑 Table des matières générale

1. [Introduction, Contexte & Problématique](#1-introduction-contexte--problématique)
2. [Modèle de Menace (Threat Model) & Vecteurs d'Attaque](#2-modèle-de-menace-threat-model--vecteurs-dattaque)
3. [Architecture Globale & Schéma des Données](#3-architecture-globale--schéma-des-données)
   - [Niveau 1 : Événements élémentaires (`events.csv`)](#niveau-1--événements-élémentaires-eventscsv)
   - [Niveau 2 : Fenêtres agrégées (`windows.csv`)](#niveau-2--fenêtres-agrégées-windowscsv)
4. [Détail Technique Étape par Étape (Le Pipeline de Détection)](#4-détail-technique-étape-par-étape-le-pipeline-de-détection)
   - [Étape 1 : Génération déterministe et Validation de Schéma](#étape-1--génération-déterministe-et-validation-de-schéma)
   - [Étape 2 : Fenêtrage temporel et Ingénierie des 7 Caractéristiques](#étape-2--fenêtrage-temporel-et-ingénierie-des-7-caractéristiques)
   - [Étape 3 : Partitionnement sans Fuite (*No Data Leakage*) & Entraînement ML](#étape-3--partitionnement-sans-fuite-no-data-leakage--entraînement-ml)
   - [Étape 4 : Moteur d'Alertes Explicables & Règles Expertes Déterministes](#étape-4--moteur-dalertes-explicables--règles-expertes-déterministes)
   - [Étape 5 : Amélioration 0 — Dashboard de Surveillance en Direct (Thème Clair, Cartes & Triage)](#étape-5--amélioration-0--dashboard-de-surveillance-en-direct-thème-clair-cartes--triage)
5. [Machine à États, Hystérésis & Liste Blanche](#5-machine-à-états-hystérésis--liste-blanche)
6. [Analyse des Faux Positifs et Limites d'Évasion Documentées](#6-analyse-des-faux-positifs-et-limites-dévasion-documentées)
7. [Évaluation Expérimentale Réelle & Analyse Critique](#7-évaluation-expérimentale-réelle--analyse-critique)
8. [Arborescence Complète & Description Fichier par Fichier](#8-arborescence-complète--description-fichier-par-fichier)
9. [Guide d'Installation, Exécution & Suite de Tests (79 tests)](#9-guide-dinstallation-exécution--suite-de-tests-79-tests)
10. [FAQ, Dépannage & Conseils pour la Soutenance](#10-faq-dépannage--conseils-pour-la-soutenance)

---

## 1. Introduction, Contexte & Problématique

### 1.1 Contexte Cyber
Les attaques par ransomware (rançongiciels) représentent l'une des menaces les plus critiques pour les systèmes d'information modernes. La phase terminale d'une telle attaque consiste à altérer massivement les fichiers sensibles de l'utilisateur (documents bureautiques, bases de données, images, archives) par chiffrement symétrique puissant (ex: AES-256), puis à renommer ces fichiers avec une extension spécifique (ex: `.locked`, `.crypto`, `.wnry`) avant d'exiger une rançon en cryptomonnaie.

### 1.2 Problématique de la Détection par Signature
Les antivirus traditionnels reposent sur la détection par empreinte (hachage MD5/SHA256, signatures statiques YARA). Ces approches échouent structurellement face aux menaces modernes :
- **Ransomwares polymorphes ou compilés à la volée** (hachage unique par victime).
- **Attaques "Living off the Land" (LotL)** : détournement d'exécutables légitimes du système (PowerShell, `certutil.exe`, `wmic.exe`).
- **Attaques zero-day** : souches inédites non encore indexées par les bases de threat intelligence.

### 1.3 Posture Défensive du Projet
Ce projet adopte une **approche purement comportementale** : plutôt que de scruter le binaire ou sa mémoire, le système observe **l'empreinte temporelle de ses actions sur le système de fichiers**.
- Il ne s'agit pas d'un système de blocage automatique (pas de tueur de processus ou de quarantaine aveugle).
- Il fournit à l'analyste SOC un **cockpit de surveillance en direct**, des explications claires en français et des preuves chiffrées issues des données, facilitant une prise de décision rapide et éclairée.

---

## 2. Modèle de Menace (Threat Model) & Vecteurs d'Attaque

Le modèle d'adversaire simulé correspond à un ransomware exécuté dans l'espace utilisateur :

1. **Énumération récursive** : Balayage rapide des arborescences de répertoires (`Documents`, `Images`, `Bureau`).
2. **Phase I/O intensive** :
   - Lecture du contenu en clair.
   - Écriture des données chiffrées (générant un fort volume d'écritures par seconde).
3. **Renommage systématique** : Modification de l'extension de chaque fichier chiffré.
4. **Ciblage multi-formats** : Attaque simultanée de formats variés (`.docx`, `.xlsx`, `.pdf`, `.jpg`, `.txt`).

### Les 4 Profils d'Activité Modélisés dans `configs/scenarios.yaml` :
- `normal` (15 scénarios) : Activité humaine nominale (frappe dans Word, navigation avec sauvegardes de cache espacées, lecture audio/vidéo).
- `batch_legit` (10 scénarios) : Traitements par lots légitimes produisant un fort volume d'I/O (archivage 7-Zip, compilations de code C++/Python, synchronisation locale de fichiers).
- `ambiguous` (5 scénarios) : Scripts d'administration, installations de logiciels, outils de nettoyage de disque (activité mixte pouvant prêter à confusion).
- `ransomware_like` (10 scénarios) : Chiffrement rapide de masse, chiffrement furtif ralenti, altération d'extensions ciblées.

---

## 3. Architecture Globale & Schéma des Données

Le système gère deux niveaux de granularité de données, spécifiés selon les standards du guide d'ingénierie :

```mermaid
flowchart TD
    subgraph Etape1 [Niveau Événementiel]
        YAML["configs/scenarios.yaml"] --> GEN["src/data_generator.py & data_generator_api.py"]
        GEN --> RAW["data/events.csv"]
        RAW --> CLEAN["src/preprocessing.py (validate_events)"]
    end

    subgraph Etape2 [Niveau Agrégé & ML]
        CLEAN --> FEAT["src/feature_engineering.py (build_windows)"]
        FEAT --> WIN["data/windows.csv (7 features)"]
        WIN --> SPLIT["src/anomaly_detection.py (split_by_scenario)"]
        SPLIT --> TR["Train (60%)"]
        SPLIT --> VAL["Validation (20%)"]
        SPLIT --> TST["Test (20%)"]
        TR --> TRAIN_IF["src/train_isolation_forest.py"]
        VAL --> CALIB["Calibration seuil optimal"]
        TRAIN_IF & CALIB --> MODELS["models/*.pkl"]
    end

    subgraph Etape3 [Surveillance en Direct]
        CLEAN --> SRC["src/event_source.py (Simulated / CSV)"]
        SRC --> LIVE["src/live_monitor.py (Machine à états)"]
        MODELS --> LIVE
        LIVE --> APP["app.py (Streamlit Thème Clair : Cartes & Triage)"]
    end
```

### Niveau 1 : Événements élémentaires (`events.csv`)
Chaque ligne modélise une opération I/O unitaire :

| Nom du champ | Type Pandas | Rôle | Description technique |
| :--- | :--- | :--- | :--- |
| `event_id` | `str` | Identifiant | Identifiant unique généré (`evt_00000001`) |
| `timestamp` | `datetime (UTC)` | Temporel | Horodatage standardisé ISO-8601 UTC |
| `scenario_id` | `str` | Contexte | Identifiant du scénario de simulation parent (`SCN_xxx`) |
| `session_id` | `str` | Contexte | Identifiant unique de session de simulation (`SES_SCN_xxx_01`) |
| `process_name` | `str` | Contexte | Nom de l'exécutable (`winword.exe`, `7z.exe`, `malware_sim.exe`) |
| `process_id` | `int` | Contexte | Identifiant de processus système numérique (PID > 0) |
| `event_type` | `str` | Métrique | Opération : `file_create`, `file_write`, `file_rename`, `file_delete` |
| `extension_before` | `str` | Métrique | Extension d'origine (`.docx`, `.pdf`, `"none"` si création) |
| `extension_after` | `str` | Métrique | Extension résultante (`.locked`, `.docx`, `"none"` si suppression) |
| `write_ops` | `int` | Métrique | Nombre d'écritures I/O physiques élémentaires associées (≥ 0) |
| `label` | `int` | Supervision | Vérité terrain binaire : `0` (bénin) ou `1` (suspect) |
| `activity_type` | `str` | Typologie | Profil global : `normal`, `batch_legit`, `ambiguous`, `ransomware_like` |

### Niveau 2 : Fenêtres agrégées (`windows.csv`)
Agrégation par triplet `(scenario_id, session_id, process_id)` sur une tranche de durée fixe (**10 secondes**).
Seules **7 caractéristiques** sont admises pour le calcul du score (toute autre métrique est strictement rejetée pour empêcher la fuite d'information) :

1. `files_modified` : Nombre de fichiers distincts touchés au cours de la fenêtre.
2. `write_count` : Somme cumulée du nombre d'opérations d'écriture (`sum(write_ops)`).
3. `extension_change_count` : Nombre d'événements où `extension_before != extension_after` (hors `"none"`).
4. `unique_extensions` : Nombre d'extensions distinctes manipulées dans la fenêtre.
5. `write_rate` : Cadence d'écriture par seconde (`write_count / window_seconds`).
6. `ext_change_ratio` : Ratio normalisé `safe_divide(extension_change_count, files_modified)`.
7. `files_modified_delta` : Écart absolu de fichiers modifiés par rapport à la fenêtre précédente du même processus.

---

## 4. Détail Technique Étape par Étape (Le Pipeline de Détection)

### Étape 1 : Génération déterministe et Validation de Schéma
* **Fichiers :** `src/data_generator.py`, `src/data_generator_api.py`, `src/preprocessing.py`
* **Mécanique :**
  - Utilisation d'un générateur pseudo-aléatoire NumPy avec graine figée (`np.random.default_rng(seed)`).
  - Même graine + même configuration = **exactement le même jeu de données au bit près**.
  - `validate_events` effectue 8 points de contrôle stricts : présence des 12 colonnes requises, absence de valeurs nulles sur les colonnes clés, validation de la syntaxe des horodatages UTC, stricte unicité des `event_id`, typologie des types d'événements et des activités permises.
  - `regenerate_synthetic_data` implémente une **écriture atomique** : le fichier est écrit dans un fichier temporaire `.tmp` dans `data/` puis renommé instantanément, évitant toute corruption en cas d'interruption. De plus, l'ancien fichier `events.csv` est archivé avec horodatage dans `data/backup/events_AAAAMMJJ_HHMMSS.csv`.

### Étape 2 : Fenêtrage temporel et Ingénierie des 7 Caractéristiques
* **Fichier :** `src/feature_engineering.py`
* **Mécanique :**
  - Groupement chronologique par processus et découpage en tranches temporelles quantifiées de 10s.
  - Calcul robuste évitant toute exception `ZeroDivisionError` grâce à `safe_divide()`.
  - Exclusion stricte de toute colonne de métadonnées (`label`, `activity_type`, `process_name`, `timestamp`) de la matrice `X` fournie aux algorithmes de Machine Learning.

### Étape 3 : Partitionnement sans Fuite (*No Data Leakage*) & Entraînement ML
* **Fichiers :** `src/anomaly_detection.py`, `src/train_isolation_forest.py`, `src/train_random_forest.py`
* **Partitionnement par scénario (`split_by_scenario`) :**
  - **Règle absolue :** Le découpage Train (60%), Validation (20%) et Test (20%) est réalisé **au niveau des identifiants de scénarios (`scenario_id`)**, avec stratification selon le type d'activité.
  - Aucun scénario n'apparaît dans plus d'un ensemble. Cela garantit que le modèle est évalué sur des sessions et des comportements temporels complètement inédits qu'il n'a jamais vus.
* **Modèle Non Supervisé (Isolation Forest) :**
  - Repose sur le principe que les anomalies sont "rares et différentes", et donc isolées beaucoup plus rapidement dans des arbres de décision aléatoires que les points nominaux.
  - Prétraitement : `RobustScaler` (médiane et écart interquartile, résistant aux valeurs aberrantes), ajusté **uniquement sur le jeu d'entraînement**.
  - Fonction de score inversée : `score_if = np.clip((-raw_score - min_val) / (max_val - min_val), 0, 1)`.
  - **Calibration rigoureuse :** Le seuil de décision est calibré par balayage (grid-search) **uniquement sur le jeu de Validation** afin de maximiser le F1-score (compromis idéal rappel / précision). **Le jeu de test est évalué une seule fois avec ce seuil figé.**
* **Modèle Supervisé (Random Forest) :**
  - Entraîné avec pondération inverse de fréquence (`class_weight="balanced"`) pour contrer le déséquilibre inhérent des classes (les événements suspects représentent une minorité des fenêtres).
  - Calcul de l'importance relative de Gini de chaque feature pour justifier l'impact de chaque variable.

### Étape 4 : Moteur d'Alertes Explicables & Règles Expertes Déterministes
* **Fichier :** `src/alert_engine.py`
* **Mécanique :**
  - Combine le score continu issu du modèle statistique avec des heuristiques métiers de cybersécurité.
  - Déclencheurs de règles :
    - Écritures massives : `write_count >= 20` (+0.35) ou `>= 50` (+0.60).
    - Renommages d'extensions : `ext_change_ratio >= 0.40` (+0.40) ou `>= 0.70` (+0.60).
    - Multiplicité d'extensions : `unique_extensions >= 5` (+0.20).
    - Cadence critique : `write_rate >= 5.0 ops/s` (+0.25).
    - Accélération soudaine : `files_modified_delta >= 8` (+0.15).
  - Toute alerte est accompagnée :
    - D'une liste de raisons formulées en français (ex: *"Changements d'extension massifs : 85.0% des opérations"*).
    - De preuves tangibles (liste des 8 derniers événements bruts).
    - De recommandations pour l'investigateur SOC.

### Étape 5 : Amélioration 0 — Dashboard de Surveillance en Direct (Thème Clair, Cartes & Triage)
* **Fichiers :** `app.py`, `src/ui_theme.py`, `src/live_monitor.py`, `src/event_source.py`
* **Principes d'interface et d'ergonomie :**
  - **Thème clair épuré :** Forcé via `.streamlit/config.toml` et stylisé par `src/ui_theme.py` (fond `#F7F8FA`, cartes blanches avec micro-ombres, aucun contraste agressif ou fond noir).
  - **Accessibilité WCAG AA :** Chaque état est identifiable par **Texte + Symbole + Couleur** :
    - ⚪ `En attente` (état initial avant réception d'événements)
    - ✅ `Normale` (activité sous les seuils d'alerte)
    - 🟡 `Anormale (surveillée)` (dépassement initial de seuil)
    - 🔴 `À investiguer` (persistance ou indicateurs concordants graves)
  - **Deux Vues Synchronisées du même Moteur :**
    1. **Vue Cartes :** Grille de synthèse dynamique. Les applications passent automatiquement en tête de liste dès qu'une anomalie est suspectée. Barre de score graduée (0 à 100%).
    2. **Vue Triage :** Structure optimisée pour les centres opérationnels de sécurité (SOC). File d'attente à gauche avec filtrage rapide (Toutes, À examiner, Normales) et dossier d'analyse détaillé à droite.
  - **Dossier d'Application Partagé :**
    - Synthèse textuelle générée en direct depuis les métriques (ex: *"unknown_proc.exe modifie 4.2× plus de fichiers que d'habitude depuis 38s"*).
    - Tableau comparatif *"Actuel vs Habituel"* avec mise en évidence des écarts par rapport à la moyenne mobile de référence.
    - Mini-graphique Plotly de tendance avec seuil critique en pointillés.
    - Journal des événements récents et consignes d'action recommandées.
  - **Panneau Latéral d'Options (Sidebar) :**
    - Régénération sécurisée des données synthétiques par scénario (`mixed`, `quiet`, `single_rw`, `multi_rw`, `intense_backup`).
    - Réglage en direct des seuils d'alerte avec mention claire *"Valeur modifiée, non calibrée"* et bouton de réinitialisation vers le seuil calibré d'origine.
    - Export du dossier d'application en JSON et du journal de transitions en CSV.

---

## 5. Machine à États, Hystérésis & Liste Blanche

Le cycle de vie d'une application sous surveillance dans `LiveMonitor` suit une machine à états finis déterministe :

```mermaid
stateDiagram-v2
    [*] --> En_Attente: Processus détecté dans le flux
    En_Attente --> Normale: Événements nominaux observés
    Normale --> Anormale: Score >= Seuil (1 fenêtre)
    Normale --> A_Investiguer: Score très élevé + >= 2 règles concordantes
    Anormale --> A_Investiguer: Anomalie persistante sur >= 2 fenêtres consécutives
    Anormale --> Normale: >= 3 fenêtres calmes consécutives (Hystérésis)
    A_Investiguer --> Normale: >= 4 fenêtres calmes consécutives (Hystérésis stricte)
```

### Règles de transition :
1. **Élévation rapide vers `🔴 À investiguer` :**
   Si une fenêtre cumule à la fois un score élevé (≥ seuil + 0.15) et au moins 2 règles d'alerte concordantes (par exemple écriture massive + renommages d'extension), l'application bascule immédiatement en priorité maximale sans attendre plusieurs fenêtres.
2. **Hystérésis de retour au calme :**
   Un attaquant ou un script légitime peut connaître des micro-pauses d'I/O. Pour éviter qu'une alerte ne disparaisse immédiatement pour réapparaître 10 secondes plus tard, le statut reste au niveau d'alerte jusqu'à l'observation de **3 fenêtres consécutives normales** (30 secondes sans activité anormale).
3. **Modération Liste Blanche Documentée :**
   Les processus critiques du système d'exploitation (`svchost.exe`, `explorer.exe`, `onedrive.exe`, etc.) subissent une réduction automatique de 50% de leur score d'anomalie pour refléter leur statut de composants d'infrastructure, tout en restant sous surveillance avec mention explicite dans leur dossier.

---

## 6. Analyse des Faux Positifs et Limites d'Évasion Documentées

### Distinction des Traitements par Lots Légitimes (`batch_legit`)
Une faiblesse classique des systèmes naïfs de détection est d'assimiler toute activité intensive à un ransomware. Notre système résout ce défi grâce à l'analyse différentielle des caractéristiques :

| Opération observée | Métriques calculées | Décision du système | Justification technique |
| :--- | :--- | :--- | :--- |
| **Archivage 7-Zip** | `write_count` élevé, `files_modified` élevé, `ext_change_ratio = 0.0` | ✅ **Normale** ou 🟡 **Surveillée** | Les fichiers sources sont lus mais conservent leur extension d'origine. L'archive créée (`.7z`) est unique. |
| **Compilation C++/Java** | Création rapide de fichiers temporaires (`.o`, `.class`) | ✅ **Normale** | Fichiers situés dans un dossier de build, aucune extension bureautique modifiée. |
| **Ransomware typique** | `write_count` très élevé, `ext_change_ratio > 0.60`, `unique_extensions >= 4` | 🔴 **À investiguer** | Cumul d'écritures rapides et de renommages systématiques sur plusieurs formats. |

### Limites Connues et Techniques d'Évasion
En conformité avec les exigences de rigueur scientifique :
1. **Attaque lente et discrète ("Slow & Low") :**
   Un malware chiffrant un fichier toutes les 2 minutes restera sous les seuils volumétriques des fenêtres de 10s (source documentée de faux négatifs).
2. **Chiffrement "In-Place" sans renommage :**
   Si le malware réécrit les octets chiffrés directement dans le fichier d'origine sans changer son extension (`ext_change_ratio = 0`), la détection repose uniquement sur le débit d'écriture.

---

## 7. Évaluation Expérimentale Réelle & Analyse Critique

Les métriques ci-dessous proviennent de l'évaluation rigoureuse du jeu de test (scénarios jamais vus lors de l'entraînement) :

| Métrique d'Évaluation | Isolation Forest (Non supervisé) | Random Forest (Supervisé) |
| :--- | :---: | :---: |
| **Précision (Precision)** | **1.000 (100%)** | **1.000 (100%)** |
| **Rappel (Recall)** | **0.720 (72.0%)** | 0.160 (16.0%) |
| **F1-Score** | **0.837** | 0.276 |
| **Taux de Faux Positifs (FPR)** | **0.00%** | **0.00%** |
| **Faux Positifs (FP)** | **0** | **0** |
| **Faux Négatifs (FN)** | **7** | 21 |
| **Spécificité** | **1.000** | **1.000** |

```text
Matrice de confusion - Isolation Forest (Test) :
                  Prédit Normal    Prédit Suspect
Réel Normal            44                 0  (0 FP)
Réel Suspect            7                18  (18 TP / 7 FN)
```

### Bilan critique :
- **0 Faux Positif :** Le calibrage strict du seuil sur le jeu de validation évite toute alerte intempestive sur les scénarios bénins et d'archivage légitime.
- **Supériorité de l'Isolation Forest :** Le modèle non supervisé généralise bien mieux le concept d'activité anormale, alors que le Random Forest a tendance à sur-ajuster et requiert un volume massif d'exemples d'attaques pour bien calibrer ses hyperplans.
- **Origine des 7 Faux Négatifs :** Correspondance exacte avec les scénarios de simulation à chiffrement ralenti, documentés dans notre modèle de menace.

---

## 8. Arborescence Complète & Description Fichier par Fichier

```text
ransomware-behavior-detection/
├── .streamlit/
│   └── config.toml                  # Force le thème clair (base='light', fond #F7F8FA)
├── configs/
│   └── scenarios.yaml               # 40 profils de scénarios de simulation détaillés
├── data/
│   ├── backup/                      # Sauvegardes horodatées avant chaque régénération
│   ├── events.csv                   # Dataset courant des événements élémentaires
│   └── windows.csv                  # Dataset calculé des fenêtres temporelles (7 features)
├── docs/
│   ├── architecture.md              # Schéma architectural et flux de données
│   ├── checklist_finale.md          # Grille d'audit sécurité et reproductibilité
│   ├── data_schema.md               # Spécification détaillée des types et colonnes
│   ├── plan_presentation.md         # Trame de soutenance orale diapo par diapo
│   ├── rapport_technique.md         # Rapport scientifique et état de l'art
│   └── requirements.md              # Cahier des charges et règles déontologiques
├── models/
│   ├── isolation_forest_pipeline.pkl# Pipeline sérialisé IF (Scaler + Estimator)
│   └── random_forest_pipeline.pkl   # Pipeline sérialisé RF
├── reports/
│   ├── evaluation_report.md         # Rapport d'évaluation synthétique
│   └── evaluation_results.json      # Résultats quantitatifs bruts sérialisés
├── src/
│   ├── alert_engine.py              # Moteur d'alertes explicables et règles métiers
│   ├── anomaly_detection.py         # Partitionnement par scénario et calibration
│   ├── data_generator.py            # Moteur de génération synthétique déterministe
│   ├── data_generator_api.py        # API d'orchestration atomique avec presets
│   ├── data_loader.py               # Chargement sécurisé des fichiers CSV/JSON (UTC)
│   ├── event_source.py              # Abstraction des flux (SimulatedSource, CsvSource)
│   ├── exploratory_analysis.py      # Statistiques descriptives et distributions
│   ├── feature_engineering.py       # Fenêtrage temporel (10s) et calcul des 7 features
│   ├── live_monitor.py              # Machine à états en direct et suivi glissant
│   ├── preprocessing.py             # Validation du schéma et nettoyage d'erreurs
│   ├── train_isolation_forest.py    # Entraînement et sauvegarde du modèle IF
│   ├── train_random_forest.py       # Entraînement et importances de features RF
│   └── ui_theme.py                  # Design tokens, palette claire, CSS, badges WCAG
├── tests/
│   ├── test_alerts.py               # Tests unitaires du moteur d'alertes (28 tests)
│   ├── test_data.py                 # Tests de génération et intégrité schéma (8 tests)
│   ├── test_detection.py            # Tests de partitionnement et scoring ML (7 tests)
│   ├── test_end_to_end.py           # Test d'intégration bout en bout pipeline (18 tests)
│   ├── test_features.py             # Tests du feature engineering et division (8 tests)
│   ├── test_live_monitor.py         # Tests de la machine à états en direct (5 tests)
│   └── test_regeneration.py         # Tests de reproductibilité et backup (5 tests)
├── app.py                           # Application principale Streamlit (Surveillance Live)
├── requirements.txt                 # Dépendances Python verrouillées
└── README.md                        # Documentation de référence complète du projet
```

---

## 9. Guide d'Installation, Exécution & Suite de Tests (79 tests)

### 9.1 Déploiement Initial
```powershell
# 1. Cloner le projet et entrer dans le dossier
cd ransomware-behavior-detection

# 2. Créer l'environnement virtuel Python
python -m venv venv

# 3. Activer l'environnement virtuel
# Sous Windows PowerShell :
.\venv\Scripts\Activate.ps1
# Sous macOS / Linux :
# source venv/bin/activate

# 4. Installer les dépendances
pip install --upgrade pip
pip install -r requirements.txt
```

### 9.2 Exécution de la Suite de Tests Automatisée
La totalité des composants est couverte par **79 tests unitaires et d'intégration** :
```powershell
.\venv\Scripts\python.exe -m pytest tests/ -v
```
*Résultat attendu :* `79 passed in ~14s` (100% au vert).

### 9.3 Lancement du Dashboard de Surveillance
```powershell
.\venv\Scripts\streamlit.exe run app.py
```
Accédez au dashboard via l'adresse locale **`http://localhost:8501`**.
Cliquez sur le bouton **`▶️ Activer`** dans le bandeau supérieur pour démarrer le flux de surveillance.

---

## 10. FAQ, Dépannage & Conseils pour la Soutenance

### ❓ Que faire si une erreur `ModuleNotFoundError` survient ?
Assurez-vous que votre terminal utilise bien l'interpréteur de l'environnement virtuel (`.\venv\Scripts\python.exe`) et que le dossier `src/` fait partie du PYTHONPATH.

### ❓ Pourquoi le système n'arrête-t-il pas les processus malveillants lui-même ?
Parce qu'il s'agit d'un **système de détection défensif à lecture seule**. Tuer un processus de manière automatisée peut provoquer un déni de service (DoS) sur des processus métier critiques (ex: interruption d'une sauvegarde légitime d'entreprise). Le rôle du système est de qualifier l'anomalie et d'assister l'opérateur humain.

### 🎯 Conseils pour la présentation orale devant l'enseignant :
1. **Souligner la rigueur méthodologique :** Rappelez que le découpage Train/Val/Test se fait **par scénario** et non par ligne aléatoire, garantissant l'absence totale de fuite de données (*Data Leakage*).
2. **Expliquer la valeur ajoutée du thème clair sobre :** Conforme aux normes professionnelles des centres opérationnels de sécurité (SOC) avec contrastes vérifiés (WCAG AA) et identification non dépendante de la couleur seule.
3. **Faire une démonstration en direct :**
   - Lancer la surveillance avec `▶️ Activer`.
   - Montrer la montée en tête de liste des processus de type `ransomware_like` dans la vue **Cartes**.
   - Basculer sur la vue **Triage**, ouvrir le dossier d'investigation et expliquer le tableau *"Actuel vs Habituel"*.
   - Déclencher une régénération avec le scénario *"Calme"* depuis le panneau latéral pour prouver l'absence de fausses alertes.

---

## 👥 Équipe de Développement & Déclaration Académique
Projet réalisé dans le cadre du cursus de Cybersécurité et Intelligence Artificielle (Octobre 2026).
Toutes les données manipulées sont strictement synthétiques et conformes aux règles de déontologie logicielle.
