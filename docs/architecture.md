# Architecture Système & Interfaces — Ransomware Behavior Detection

Ce document décrit l'architecture générale du pipeline de détection comportementale en 8 étapes, son schéma de flux de données ASCII, et le tableau des contrats d'interface logicielle.

---

## 1. Le Pipeline de Détection en 8 Étapes

Le système traite les flux de données de bout en bout de manière séquentielle, modulaire et découplée :

```
[1. Scénarios YAML]
         │
         ▼
[2. Génération / Ingestion] ────► data/events.csv (logs unitaires)
         │
         ▼
[3. Validation & Nettoyage] ────► événements conformes & rapport d'erreurs
         │
         ▼
[4. Fenêtrage & Features]   ────► data/windows.csv (7 métriques par fenêtre)
         │
         ▼
[5. Découpage par Scénario] ────► (Train, Val, Test) cloisonnés
         │
         ▼
[6. Modélisation ML]        ────► Isolation Forest (non-sup) / Random Forest
         │
         ▼
[7. Moteur d'Alerte]        ────► Décisions 3 états (Normal / Anormal / À investiguer)
         │
         ▼
[8. Dashboard Streamlit]    ────► Visualisation, timeline, explicabilité
```

### Détail des 8 étapes :
1. **Spécification des Scénarios (`configs/scenarios.yaml`)** : Définition des paramètres probabilistes (taux d'écritures, changements d'extensions, types de processus) pour les activités saines et malveillantes.
2. **Génération & Ingestion (`src/data_generator.py`, `src/data_loader.py`)** : Production déterministe (`seed`) d'enregistrements d'événements sans toucher au disque réel.
3. **Validation & Contrôle d'Intégrité (`src/preprocessing.py`)** : Rejet des anomalies structurelles (types invalides, valeurs négatives, doublons, horodatages non-UTC).
4. **Ingénierie de Caractéristiques & Fenêtrage (`src/feature_engineering.py`)** : Regroupement temporel en fenêtres de 10 secondes et calcul des 7 features comportementales.
5. **Cloisonnement & Partitionnement (`src/preprocessing.py`)** : Découpage Train/Validation/Test **strictement par scénarios complets** pour éliminer les fuites de corrélation temporelle.
6. **Entraînement des Modèles (`src/train_isolation_forest.py`, `src/train_random_forest.py`)** :
   - Isolation Forest : entraîné sur des comportements normaux uniquement.
   - Random Forest : entraîné avec labels pour servir d'étalon comparatif supervisé.
7. **Moteur d'Alerte Explicable (`src/alert_engine.py`)** : Inférence, calibration des seuils sur le jeu de validation, et qualification des alertes en 3 niveaux avec identification des causes.
8. **Restitution & Dashboard (`app.py`)** : Présentation interactive pour l'analyste SOC avec inspection chronologique des alertes.

---

## 2. Schéma ASCII du Flux de Données

```text
+---------------------------------------------------------------------------------+
|                                 CONFIGURATION                                   |
|   configs/scenarios.yaml (~40 scénarios : 15 normal, 10 batch, 5 amb, 10 rw)     |
+---------------------------------------------------------------------------------+
                                         │
                                         ▼
+---------------------------------------------------------------------------------+
|                        ETAPE 1 & 2 : DATA GENERATOR                             |
|   generate_dataset(config, seed=42)                                             |
|   Output: events.csv                                                            |
|   [event_id, timestamp, process_name, event_type, extension_before/after, ...]  |
+---------------------------------------------------------------------------------+
                                         │
                                         ▼
+---------------------------------------------------------------------------------+
|                   ETAPE 3 : DATA LOADER & PREPROCESSING                         |
|   load_events(path) -> DataFrame                                                |
|   validate_events(df) -> (df_valide, rapport_erreurs)                           |
+---------------------------------------------------------------------------------+
                                         │
                                         ▼
+---------------------------------------------------------------------------------+
|                     ETAPE 4 : FEATURE ENGINEERING                               |
|   build_windows(df, window_seconds=10) -> windows.csv                           |
|   Features: [files_modified, write_count, extension_change_count, ...]          |
+---------------------------------------------------------------------------------+
                                         │
                                         ▼
+---------------------------------------------------------------------------------+
|                        ETAPE 5 : DATA SPLITTING                                 |
|   split_by_scenario(df, ratios=[0.6, 0.2, 0.2], seed=42)                        |
|   Output: (Train_Set, Val_Set, Test_Set) [Partitionnement par scenario_id]     |
+---------------------------------------------------------------------------------+
                         │                                │
                         ▼                                ▼
+----------------------------------+    +-----------------------------------------+
| ETAPE 6A : ISOLATION FOREST      |    | ETAPE 6B : RANDOM FOREST (SUPERVISÉ)   |
| train_if(X_train_normal)         |    | train_rf(X_train, y_train)              |
| score_if(model, X)               |    | score_rf(model, X)                      |
+----------------------------------+    +-----------------------------------------+
                         │                                │
                         └────────────────┬───────────────┘
                                          ▼
+---------------------------------------------------------------------------------+
|                         ETAPE 7 : ALERT ENGINE                                  |
|   decide(scores, thresholds) -> [Normal, Anormal, À investiguer]                |
|   build_alerts(windows, scores) -> DataFrame alerts avec explications           |
+---------------------------------------------------------------------------------+
                                         │
                                         ▼
+---------------------------------------------------------------------------------+
|                   ETAPE 8 : EVALUATION & DASHBOARD                              |
|   evaluate(y_true, y_pred) -> metrics (Precision, Recall, F1, ROC-AUC)          |
|   Streamlit App (app.py) -> Visualisation interactive & timeline                |
+---------------------------------------------------------------------------------+
```

---

## 3. Tableau des Contrats d'Interfaces Logicielles

Toutes les fonctions du projet respectent strictement ces signatures typées :

| Fonction | Module | Paramètres d'entrée | Type de retour | Rôle principal |
| :--- | :--- | :--- | :--- | :--- |
| `generate_dataset` | `src.data_generator` | `config: dict`, `seed: int = 42` | `pd.DataFrame` | Génère les événements synthétiques conformément aux scénarios YAML. |
| `load_events` | `src.data_loader` | `path: str \| Path` | `pd.DataFrame` | Charge un fichier de logs (CSV ou JSON) en parsant les horodatages UTC. |
| `validate_events` | `src.preprocessing` | `df: pd.DataFrame` | `tuple[pd.DataFrame, dict]` | Filtre les données invalides et produit un dictionnaire d'audit d'erreurs. |
| `build_windows` | `src.feature_engineering` | `df: pd.DataFrame`, `window_seconds: int = 10` | `pd.DataFrame` | Agrège les événements élémentaires par fenêtre temporelle et extrait les 7 features. |
| `split_by_scenario` | `src.preprocessing` | `df: pd.DataFrame`, `ratios: list[float] = [0.6, 0.2, 0.2]`, `seed: int = 42` | `tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]` | Découpe un DataFrame en (train, val, test) par groupe de scénarios sans fuite de données. |
| `train_if` | `src.train_isolation_forest` | `X_train: pd.DataFrame`, `**kwargs` | `sklearn.ensemble.IsolationForest` | Entraîne l'Isolation Forest sur les données saines. |
| `score_if` | `src.train_isolation_forest` | `model: IsolationForest`, `X: pd.DataFrame` | `np.ndarray` | Calcule les scores d'anomalie normalisés $[0, 1]$. |
| `train_rf` | `src.train_random_forest` | `X_train: pd.DataFrame`, `y_train: pd.Series`, `**kwargs` | `sklearn.ensemble.RandomForestClassifier` | Entraîne le classifieur Random Forest supervisé. |
| `decide` | `src.alert_engine` | `scores: np.ndarray`, `threshold_abnormal: float`, `threshold_investigate: float` | `np.ndarray` | Attribue les statuts (`normal`, `anormal`, `à investiguer`). |
| `build_alerts` | `src.alert_engine` | `windows: pd.DataFrame`, `scores: np.ndarray` | `pd.DataFrame` | Construit la table enrichie des alertes avec motifs explicatifs. |
| `evaluate` | `src.evaluation` | `y_true: np.ndarray`, `y_pred: np.ndarray` | `dict[str, float]` | Calcule Recall, Precision, F1-score, Faux Positifs, etc. |
