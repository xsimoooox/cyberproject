# Rapport d'évaluation — Ransomware Behavior Detection

> **Données synthétiques uniquement.** Ce rapport porte sur un prototype académique.
> Aucun chiffre n'est inventé : tous proviennent de l'exécution de `src/train_and_evaluate.py`
> avec la graine aléatoire 42 et la configuration `configs/scenarios.yaml`.

---

## 1. Méthodologie

### 1.1 Découpage par scénario (éviter le data leakage)

Le jeu de données est composé de **40 scénarios** indépendants (chacun représentant
une session système simulée). Le découpage est réalisé **par scénario entier** :

| Ensemble | Part | Scénarios inclus |
|----------|------|-----------------|
| Entraînement | 60 % | 24 scénarios |
| Validation | 20 % | 8 scénarios |
| Test | 20 % | 8 scénarios |

> **Pourquoi par scénario ?** Découper au niveau des fenêtres ou des événements
> individuels créerait une fuite temporelle : le modèle verrait des fenêtres du
> même processus à la fois en train et en test, ce qui gonflerait artificiellement
> les performances.

Scénarios du jeu de test (obtenus lors de l'exécution réelle) :

```
SCN_AMB_001, SCN_BATCH_003, SCN_BATCH_005,
SCN_NORM_001, SCN_NORM_004, SCN_NORM_014,
SCN_RW_003,  SCN_RW_004
```

### 1.2 Calibration des seuils sur la validation

Les seuils de décision sont calibrés **exclusivement sur le jeu de validation**,
en minimisant le taux de faux positifs (FPR cible ≤ 10 %) tout en maximisant le rappel.

| Modèle | Seuil calibré (validation) |
|--------|--------------------------:|
| Isolation Forest | 0.5138 |
| Random Forest | 0.9899 |

Le seuil RF très élevé reflète un manque de données d'entraînement positives
(peu de scénarios `ransomware_like` dans le jeu synthétique de 40 scénarios).

### 1.3 Évaluation sur le test (une seule fois)

Le jeu de test n'a été évalué **qu'une seule fois**, après la calibration.
Aucun ajustement de seuil ni de paramètre n'a été réalisé après avoir vu les résultats de test.

---

## 2. Résultats réels

### 2.1 Isolation Forest (non supervisé)

| Métrique | Valeur |
|----------|-------:|
| Précision | **1.000** |
| Rappel | **0.720** |
| F1-score | **0.837** |
| Taux de faux positifs | **0.000** |
| Spécificité | **1.000** |
| Exactitude globale | **0.899** |

**Matrice de confusion (test) :**

|  | Prédit Normal | Prédit Anormal |
|--|:---:|:---:|
| **Réel Normal** | 44 (VN) | 0 (FP) |
| **Réel Anormal** | 7 (FN) | 18 (VP) |

**Détail par type d'activité :**

| Type | Fenêtres | Suspects réels | Alertes déclenchées | FP | FN | Taux de détection |
|------|:--------:|:--------------:|:-------------------:|:--:|:--:|:-----------------:|
| normal | 24 | 0 | 0 | 0 | 0 | — |
| batch_legit | 10 | 0 | 0 | 0 | 0 | — |
| ambiguous | 10 | 0 | 0 | 0 | 0 | — |
| ransomware_like | 25 | 25 | 18 | 0 | **7** | **72 %** |

**Délai de détection (MTTD) :**
- Scénarios malveillants évalués : 2
- Scénarios détectés dès la 1ʳᵉ fenêtre active : 2/2
- Délai moyen : 0.0 s *(borné par la fenêtre de 10 s)*

### 2.2 Random Forest (supervisé)

| Métrique | Valeur |
|----------|-------:|
| Précision | **1.000** |
| Rappel | **0.160** |
| F1-score | **0.276** |
| Taux de faux positifs | **0.000** |
| Spécificité | **1.000** |
| Exactitude globale | **0.696** |

**Matrice de confusion (test) :**

|  | Prédit Normal | Prédit Anormal |
|--|:---:|:---:|
| **Réel Normal** | 44 (VN) | 0 (FP) |
| **Réel Anormal** | 21 (FN) | 4 (VP) |

**Importance des features (Random Forest) :**

| Rang | Feature | Importance |
|:----:|---------|----------:|
| 1 | write_rate | 0.2039 |
| 2 | write_count | 0.1871 |
| 3 | ext_change_ratio | 0.1597 |
| 4 | files_modified | 0.1457 |
| 5 | extension_change_count | 0.1190 |
| 6 | files_modified_delta | 0.0995 |
| 7 | unique_extensions | 0.0851 |

---

## 3. Comparaison équitable des modèles

| Critère | Isolation Forest | Random Forest |
|---------|:----------------:|:-------------:|
| Type | Non supervisé | Supervisé |
| Labels requis à l'entraînement | ✗ | ✓ |
| Rappel (test) | **0.72** | 0.16 |
| F1 (test) | **0.84** | 0.28 |
| Faux positifs | **0** | **0** |
| Seuil calibré | 0.514 | 0.990 |
| Avantage principal | Détecte sans labels | Précision maximale si données suffisantes |
| Faiblesse principale | 7 FN sur scénarios discrets | Rappel très bas (données déséquilibrées) |

**Conclusion de comparaison :** Sur ce jeu synthétique de taille limitée,
l'Isolation Forest surpasse nettement le Random Forest en rappel (72 % vs 16 %).
Cela s'explique par le déséquilibre fort des classes dans les données d'entraînement :
le RF apprend que "prédire normal" est presque toujours correct, ce qui lui donne
un seuil calibré très conservateur (0.99).

---

## 4. Analyse des erreurs

### 4.1 Faux négatifs de l'Isolation Forest (7 fenêtres manquées)

Les 7 fenêtres `ransomware_like` non détectées correspondent à des **scénarios discrets**
où les indicateurs volumétriques restent proches des valeurs normales :
- Peu d'opérations d'écriture par fenêtre (chiffrement lent ou par lots espacés)
- Ratio de changement d'extension faible (une seule extension ajoutée)
- Taux d'écriture modéré

Ces scénarios illustrent la limite fondamentale des approches comportementales :
un adversaire suffisamment patient peut rester sous les seuils de détection.

### 4.2 Faux négatifs du Random Forest (21 fenêtres manquées)

Le RF échoue massivement en raison du **seuil très élevé** (0.99) imposé par
la calibration sur validation. Ce seuil reflète un jeu d'entraînement très
déséquilibré : les données synthétiques de 40 scénarios produisent beaucoup plus
de fenêtres normales que de fenêtres suspectes. La pondération `class_weight='balanced'`
compense partiellement, mais ne suffit pas avec si peu de scénarios malveillants.

### 4.3 Zéro faux positif (pour les deux modèles)

Les types `batch_legit` et `ambiguous` ne produisent **aucun faux positif**,
ce qui semble très favorable. Cependant, cette absence s'explique principalement par :
1. Le seuil calibré très conservateur du RF.
2. Le fait que les scénarios `batch_legit` synthétiques ne simulent pas
   suffisamment de comportements légitimes à haute volumétrie (sauvegarde en masse,
   archivage, compilation).

Sur de vraies données, les taux de faux positifs seraient probablement plus élevés.

---

## 5. Limites de l'évaluation

1. **Données synthétiques** : les 40 scénarios sont générés algorithmiquement
   à partir de distributions paramétriques. Ils ne capturent pas la diversité
   et le bruit des journaux réels (Sysmon, Windows Event Log).

2. **Taille du jeu de test** : 69 fenêtres au total dont 25 positives.
   Les intervalles de confiance sur les métriques sont très larges.

3. **Scénarios homogènes** : chaque scénario simule un seul type d'activité.
   Les vraies intrusions mixent des comportements normaux et malveillants au sein
   d'une même session.

4. **Fenêtrage fixe de 10 s** : un ransomware réel adapte sa vitesse.
   Une fenêtre fixe peut rater les attaques très lentes ou sur-segmenter les rapides.

5. **Absence de dérive temporelle** : le modèle est évalué sur des données
   générées par le même processus que les données d'entraînement.
   En production, la distribution évolue (nouveaux logiciels, nouvelles habitudes).
