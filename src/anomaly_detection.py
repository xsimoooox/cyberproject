"""Module de détection d'anomalies et de partitionnement de données.

Ce module gère le partitionnement scientifique sans fuite d'information
(Data Leakage) et servira de point d'entrée pour le scoring des anomalies.
"""

from __future__ import annotations

from typing import List, Set, Tuple

import numpy as np
import pandas as pd


def split_by_scenario(
    df: pd.DataFrame,
    ratios: Tuple[float, float, float] = (0.6, 0.2, 0.2),
    seed: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Découpe un DataFrame en ensembles Train / Validation / Test PAR SCÉNARIO.

    RÈGLE DE RIGUEUR CYBERSÉCURITÉ / ML :
    Le partitionnement s'effectue strictement au niveau du scénario (`scenario_id`)
    avec stratification raisonnable par `activity_type` pour s'assurer que chaque
    ensemble contienne une proportion représentative des différents types d'activité
    (normal, batch_legit, ambiguous, ransomware_like).

    Vérification stricte : aucun `scenario_id` n'apparaît dans deux jeux distincts.

    Args:
        df: DataFrame contenant les colonnes 'scenario_id' et 'activity_type'.
        ratios: Proportions cibles (train, val, test) sommant à 1.0 (défaut : (0.6, 0.2, 0.2)).
        seed: Graine pseudo-aléatoire pour la reproductibilité (défaut : 42).

    Returns:
        Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]: (df_train, df_val, df_test).

    Raises:
        KeyError: Si 'scenario_id' ou 'activity_type' est absent.
        ValueError: Si la somme des ratios n'est pas égale à 1.0.
    """
    if "scenario_id" not in df.columns:
        raise KeyError("La colonne 'scenario_id' est requise pour partitionner par scénario.")
    if "activity_type" not in df.columns:
        raise KeyError("La colonne 'activity_type' est requise pour stratifier les scénarios.")

    if not np.isclose(sum(ratios), 1.0):
        raise ValueError(f"La somme des ratios {ratios} doit être égale à 1.0.")

    rng = np.random.default_rng(seed)

    # Dictionnaire des scénarios uniques groupés par activity_type
    scenarios_by_type = (
        df[["scenario_id", "activity_type"]]
        .drop_duplicates()
        .groupby("activity_type")["scenario_id"]
        .apply(list)
        .to_dict()
    )

    train_scenarios: Set[str] = set()
    val_scenarios: Set[str] = set()
    test_scenarios: Set[str] = set()

    for act_type, scn_list in sorted(scenarios_by_type.items()):
        # Mélange déterministe des scénarios pour ce type d'activité
        shuffled = np.array(scn_list)
        rng.shuffle(shuffled)

        n_type = len(shuffled)
        if n_type == 1:
            # Si un seul scénario existe pour ce type, on l'alloue au train
            train_scenarios.add(shuffled[0])
            continue
        elif n_type == 2:
            train_scenarios.add(shuffled[0])
            test_scenarios.add(shuffled[1])
            continue

        n_train = max(1, int(np.floor(ratios[0] * n_type)))
        n_val = max(1, int(np.floor(ratios[1] * n_type)))

        # Ajustement pour garantir que test ait au moins un élément si n_type >= 3
        if n_train + n_val >= n_type:
            n_train = max(1, n_type - 2)
            n_val = 1

        train_part = shuffled[:n_train]
        val_part = shuffled[n_train : n_train + n_val]
        test_part = shuffled[n_train + n_val :]

        train_scenarios.update(train_part)
        val_scenarios.update(val_part)
        test_scenarios.update(test_part)

    # --------------------------------------------------------------------------
    # CONTRÔLE DE SÉCURITÉ CRITIQUE : VÉRIFICATION D'ABSENCE STRICTE DE FUITE
    # --------------------------------------------------------------------------
    overlap_train_val = train_scenarios.intersection(val_scenarios)
    overlap_train_test = train_scenarios.intersection(test_scenarios)
    overlap_val_test = val_scenarios.intersection(test_scenarios)

    if overlap_train_val or overlap_train_test or overlap_val_test:
        raise RuntimeError(
            f"ERREUR CRITIQUE DE DATA LEAKAGE : chevauchement détecté entre scénarios !\n"
            f"Train/Val: {overlap_train_val}, Train/Test: {overlap_train_test}, Val/Test: {overlap_val_test}"
        )

    df_train = df[df["scenario_id"].isin(train_scenarios)].copy()
    df_val = df[df["scenario_id"].isin(val_scenarios)].copy()
    df_test = df[df["scenario_id"].isin(test_scenarios)].copy()

    return df_train, df_val, df_test


def calibrate_threshold(
    scores_val: np.ndarray,
    y_val: np.ndarray,
    metric: str = "f1",
) -> float:
    """Calibre le seuil d'anomalie optimal STRICTEMENT sur le jeu de VALIDATION.

    RÈGLE DE RIGUEUR SCIENTIFIQUE :
    Le seuil ne doit JAMAIS être ajusté sur le jeu de test.
    Cette fonction balaye les seuils candidats sur la validation et sélectionne
    la valeur qui maximise le F1-score (ou équilibre le rappel et les faux positifs).

    Args:
        scores_val: Scores d'anomalie [0, 1] prédits sur l'ensemble de validation.
        y_val: Vérité terrain binaire (0 ou 1) de l'ensemble de validation.
        metric: Métrique d'optimisation (défaut : 'f1').

    Returns:
        float: Seuil d'anomalie calibré.
    """
    scores_arr = np.asarray(scores_val, dtype=float)
    y_true_arr = np.asarray(y_val, dtype=int)

    if len(scores_arr) != len(y_true_arr):
        raise ValueError("Les tailles de scores_val et y_val doivent correspondre.")

    candidate_thresholds = np.linspace(
        start=float(np.min(scores_arr)),
        stop=float(np.max(scores_arr)),
        num=100,
    )

    best_threshold = 0.5
    best_f1 = -1.0

    for thresh in candidate_thresholds:
        preds = (scores_arr >= thresh).astype(int)
        tp = int(np.sum((preds == 1) & (y_true_arr == 1)))
        fp = int(np.sum((preds == 1) & (y_true_arr == 0)))
        fn = int(np.sum((preds == 0) & (y_true_arr == 1)))

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

        if f1 > best_f1:
            best_f1 = f1
            best_threshold = float(thresh)

    return best_threshold


def decide(scores: np.ndarray, threshold: float) -> np.ndarray:
    """Attribue une décision binaire (0: Normal, 1: Anormal/Suspect) selon un seuil.

    Args:
        scores: Vecteur de scores continus (plus grand = plus anormal).
        threshold: Seuil de coupure préalablement calibré sur la validation.

    Returns:
        np.ndarray: Vecteur d'entiers {0, 1} de décisions.
    """
    scores_arr = np.asarray(scores, dtype=float)
    return (scores_arr >= threshold).astype(int)
