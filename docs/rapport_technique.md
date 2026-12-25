# Rapport Technique — Ransomware Behavior Detection
### Prototype académique de détection comportementale par analyse de journaux

**Auteurs :** Équipe étudiante (4 membres)
**Cadre :** Projet académique — Cybersécurité et Machine Learning
**Date :** Octobre 2026
**Statut :** Prototype de démonstration — données synthétiques uniquement

---

## 1. Introduction et Problématique

### 1.1 Contexte

Les ransomwares constituent l'une des menaces les plus coûteuses de la cybersécurité
moderne. Selon les rapports sectoriels, ils représentent une part croissante des
incidents de sécurité touchant entreprises, hôpitaux et institutions publiques.
La détection tardive amplifie les dommages : plus le chiffrement avance, plus la
restauration est complexe et coûteuse.

### 1.2 Problématique

Les solutions antivirales basées sur les signatures échouent face aux variantes
polymorphes et aux attaques « Living off the Land » (utilisation d'outils légitimes
à des fins malveillantes). L'approche comportementale vise à détecter non pas le
code malveillant, mais le **schéma d'actions** qu'il produit sur le système de fichiers.

### 1.3 Objectif du prototype

Développer un système académique qui :
- Analyse des journaux d'événements système synthétiques
- Détecte des fenêtres temporelles présentant des comportements anormaux
- Génère des alertes explicables graduées (normal / à investiguer / anormal)
- Affiche les résultats dans un dashboard interactif
- N'effectue jamais d'action automatique et ne présente jamais une anomalie comme une preuve d'attaque

---

## 2. État de l'Art (Simplifié)

### 2.1 Approches basées sur les signatures

Les antivirus classiques comparent les empreintes numériques des fichiers à une base
de signatures connues. Avantage : précision sur les menaces connues. Limite : inefficaces
sur les variantes inconnues (zero-day) et les attaques fileless.

### 2.2 Approches comportementales

Plutôt que d'identifier un code malveillant, ces systèmes observent les actions :
- **Volumétrie** : nombre de fichiers modifiés par unité de temps
- **Extension** : renommages massifs avec une nouvelle extension (.locked, .enc…)
- **Processus** : accès inhabituel à de nombreux dossiers différents

Des travaux académiques (Continella et al., 2016 — ShieldFS ; Kharraz et al., 2016 —
UNVEIL) montrent que les ransomwares présentent des empreintes I/O distinctives
décelables par des modèles légers.

### 2.3 Choix de l'Isolation Forest et du Random Forest

- **Isolation Forest** (Liu et al., 2008) : algorithme non supervisé qui isole les
  anomalies en construisant des arbres aléatoires. Approprié quand les labels sont
  absents ou rares. Paramètre clé : `contamination` (proportion supposée d'anomalies).

- **Random Forest** : ensemble d'arbres de décision entraîné sur des données étiquetées.
  Robuste au bruit, interprétable via l'importance des features. Nécessite des labels.

---

## 3. Architecture du Système

```
configs/scenarios.yaml
        │
        ▼
src/data_generator.py ──────► data/events.csv
        │
        ▼
src/preprocessing.py (validate_events)
        │
        ▼
src/feature_engineering.py (build_windows, 10s)
        │                        │
        ▼                        ▼
data/windows.csv          get_feature_matrix()
        │                        │
        ├──── Train (60%) ────── ▼
        ├──── Val   (20%) ──► train_if / train_rf
        └──── Test  (20%) ──► score_if / score_rf
                                 │
                         calibrate_threshold (val uniquement)
                                 │
                              decide()
                                 │
                         src/alert_engine.py
                         (build_alerts, règles + score)
                                 │
                              app.py
                         (Dashboard Streamlit, 7 sections)
```

**Principes architecturaux :**
- Séparation stricte données / logique / affichage
- Scalers ajustés exclusivement sur le train
- Seuils calibrés sur la validation, test évalué une seule fois
- Aucune action automatique ; alertes et recommandations seulement

---

## 4. Données et Schéma

### 4.1 Générateur synthétique

40 scénarios définis dans `configs/scenarios.yaml` couvrent 4 types d'activité :

| Type | Description | Label |
|------|-------------|:-----:|
| `normal` | Bureautique, navigation, IDE | 0 |
| `batch_legit` | Sauvegarde, archivage, compilation | 0 |
| `ambiguous` | Convertisseur de fichiers, antivirus | 0 |
| `ransomware_like` | Chiffrement massif simulé | 1 |

### 4.2 Schéma d'un événement

| Colonne | Type | Description |
|---------|------|-------------|
| event_id | str | Identifiant unique |
| timestamp | datetime UTC | Horodatage de l'événement |
| scenario_id | str | Identifiant du scénario |
| session_id | str | Session système |
| process_name | str | Nom du processus |
| process_id | int | PID |
| event_type | str | CREATE / WRITE / RENAME / DELETE |
| extension_before | str | Extension avant renommage |
| extension_after | str | Extension après renommage |
| write_ops | int | Opérations d'écriture |
| label | int | 0 = normal, 1 = suspect |
| activity_type | str | Type d'activité du scénario |

---

## 5. Features (Indicateurs de Comportement)

Les 7 features sont calculées par fenêtre temporelle de 10 secondes,
groupées par `(session_id, process_id)` :

| Feature | Formule | Interprétation défensive |
|---------|---------|--------------------------|
| `write_count` | Σ write_ops | Volume total d'écritures |
| `files_modified` | count(file_path distincts) | Dispersion sur fichiers |
| `extension_change_count` | count(ext_before ≠ ext_after) | Renommages avec changement |
| `unique_extensions` | count(extensions distinctes) | Diversité de types ciblés |
| `write_rate` | write_count / durée_fenêtre | Cadence d'écriture |
| `ext_change_ratio` | extension_change_count / write_count | Proportion de renommages |
| `files_modified_delta` | files_modified – prev_files_modified | Accélération inter-fenêtres |

**Features exclues intentionnellement :** `process_name`, `file_path`, `label`,
`scenario_id`, `session_id`, `timestamp` — pour éviter la fuite de données et
garantir la généralisation.

---

## 6. Modèles et Entraînement

### 6.1 Isolation Forest

- **Pipeline** : `RobustScaler` → `IsolationForest(n_estimators=150, contamination=0.08)`
- **Normalisation** : `RobustScaler` (robuste aux valeurs extrêmes)
- **Score** : transformé pour que les valeurs plus élevées = plus anormal, normalisé [0, 1]
- **Paramètre contamination** : proportion supposée d'anomalies dans les données d'entraînement.
  Doit être calibré ; un réglage trop bas sature les alertes, trop haut crée des faux positifs.

### 6.2 Random Forest

- **Pipeline** : `StandardScaler` → `RandomForestClassifier(n_estimators=100, class_weight='balanced')`
- **Gestion du déséquilibre** : `class_weight='balanced'` pondère les classes inversement
  proportionnellement à leur fréquence dans les données d'entraînement
- **Score** : probabilité d'appartenance à la classe 1 (anormal), en [0, 1]

### 6.3 Calibration du seuil

Sur le jeu de validation uniquement, le seuil est choisi pour maximiser le F1-score.
Ce seuil est figé avant l'évaluation sur le test.

---

## 7. Évaluation

*Tous les chiffres proviennent de l'exécution réelle. Voir `reports/evaluation_report.md`
pour l'analyse complète.*

### 7.1 Résultats globaux

| Modèle | Précision | Rappel | F1 | FP |
|--------|:---------:|:------:|:--:|:--:|
| Isolation Forest | 1.00 | **0.72** | **0.84** | 0 |
| Random Forest | 1.00 | 0.16 | 0.28 | 0 |

### 7.2 Analyse

L'Isolation Forest est significativement plus performant sur ce jeu de données
synthétique en raison du déséquilibre fort des classes. Le Random Forest apprend
un seuil très conservateur (0.99) qui minimise les faux positifs au détriment du rappel.

Les 7 faux négatifs de l'IF correspondent à des scénarios à comportement discret
(peu d'écritures, changements d'extension rares) — limites structurelles de l'approche
volumétrique.

---

## 8. Dashboard Streamlit

Le dashboard `app.py` expose 7 sections :

1. **Vue d'ensemble** : KPIs, distribution des sévérités, histogramme des scores
2. **Explorateur d'événements** : filtre par session, activité, label
3. **Activité suspecte** : alertes détaillées avec raisons et recommandations
4. **Chronologie** : évolution temporelle des scores
5. **Analyse processus** : statistiques et heatmap par processus
6. **Performance modèles** : matrices de confusion, importance des features
7. **Gestion des données** : régénération, statistiques, statut fichiers

Un bandeau permanent rappelle le caractère synthétique des données.

---

## 9. Sécurité et Éthique

### 9.1 Ce que le système fait

- Lit des journaux synthétiques → produit des alertes → affiche des recommandations

### 9.2 Ce que le système ne fait jamais

- Créer ou exécuter du code malveillant
- Chiffrer, supprimer ou modifier des fichiers
- Prendre des décisions automatiques
- Présenter une anomalie comme une attaque confirmée

### 9.3 Utilisation responsable

Ce prototype ne doit pas être déployé sur un système en production sans :
- Une validation sur de vraies données (Sysmon, Windows Event Log) dans un environnement autorisé
- Une phase d'ajustement des seuils sur des données opérationnelles réelles
- La supervision d'un professionnel de la cybersécurité

---

## 10. Limites

1. **Données synthétiques** : les scénarios ne capturent pas la complexité des vraies traces
2. **Jeu de test petit** : 69 fenêtres au total — les intervalles de confiance sont larges
3. **Fenêtres fixes** : la granularité de 10 s est arbitraire
4. **Attaques lentes** : un ransomware patient restant sous les seuils n'est pas détecté
5. **Absence de contexte réseau** : seuls les événements fichiers sont analysés
6. **Pas de modèle de dérive** : le comportement de base évolue dans le temps (concept drift)

---

## 11. Perspectives

Les évolutions suivantes sont identifiées comme axes de recherche future,
non implémentées dans ce prototype :

1. **Intégration de Sysmon** : remplacer les données synthétiques par de vraies traces
   Sysmon dans un environnement de laboratoire autorisé
2. **Détection des attaques lentes** : fenêtres adaptatives ou modèles de séries temporelles
3. **Jeux de données publics** : CICMaldroid, OTFS, UMASS Ransomware Dataset
4. **Autoencoder LSTM** : capturer les dépendances temporelles entre fenêtres
5. **Modèle de dérive** : détecter l'évolution du comportement de base dans le temps
6. **Corrélation multi-processus** : identifier des scénarios impliquant plusieurs PIDs
7. **Intégration SIEM** : export au format STIX/TAXII ou CEF pour intégration SOC

---

## 12. Conclusion

Ce prototype démontre la faisabilité d'une approche comportementale légère pour
la détection de patterns ransomware-like dans des journaux système. Sur les données
synthétiques utilisées :

- L'Isolation Forest atteint un rappel de **72 %** avec **0 faux positif** sur le test
- Le Random Forest est pénalisé par le déséquilibre des classes (rappel 16 %)
- Les 7 features comportementales capturent les signaux volumétriques essentiels
- Le moteur d'alertes fournit des explications lisibles sans fabriquer de conclusions

Les limites structurelles — données synthétiques, jeu de test réduit, fenêtrage fixe —
sont explicites et documentées. Toute conclusion sur des ransomwares réels nécessiterait
une validation sur de vraies données dans un cadre autorisé.
