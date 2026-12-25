"""Module d'évaluation honnête et rigoureuse des modèles de détection.

Fournit des métriques complètes de performance, une ventilation par type d'activité
(pour identifier précisément les faux positifs dans les cas batch et ambigus),
et une analyse du délai de détection (MTTD).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import numpy as np
import pandas as pd


def evaluate(
    y_true: np.ndarray | pd.Series,
    y_pred: np.ndarray | pd.Series,
) -> Dict[str, Any]:
    """Calcule les métriques d'évaluation globales pour la détection binaire.

    Métriques retournées :
    - Precision : TP / (TP + FP) — exactitude des alertes émises
    - Recall (Sensibilité) : TP / (TP + FN) — proportion d'attaques détectées
    - F1-score : moyenne harmonique de la précision et du rappel
    - FPR (False Positive Rate) : FP / (FP + TN) — proportion d'activités bénignes faussement alertées
    - Specificity : TN / (TN + FP) — capacité à ne pas alarmer sur les activités saines
    - Accuracy : (TP + TN) / Total
    - Confusion Matrix : {'tn': int, 'fp': int, 'fn': int, 'tp': int}

    Args:
        y_true: Vérités terrain binaires (0 ou 1).
        y_pred: Prédictions binaires du modèle (0 ou 1).

    Returns:
        Dict[str, Any]: Dictionnaire de métriques arrondi à 4 décimales.
    """
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)

    if len(yt) != len(yp):
        raise ValueError(f"Incohérence de taille : y_true ({len(yt)}) vs y_pred ({len(yp)}).")

    tp = int(np.sum((yp == 1) & (yt == 1)))
    fp = int(np.sum((yp == 1) & (yt == 0)))
    fn = int(np.sum((yp == 0) & (yt == 1)))
    tn = int(np.sum((yp == 0) & (yt == 0)))

    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (
        float(2 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    specificity = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    accuracy = float((tp + tn) / len(yt)) if len(yt) > 0 else 0.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "specificity": round(specificity, 4),
        "accuracy": round(accuracy, 4),
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
    }


def evaluate_by_activity_type(
    df_windows: pd.DataFrame,
    y_pred: np.ndarray | pd.Series,
) -> pd.DataFrame:
    """Ventile les performances par type d'activité pour isoler les faux positifs.

    Cette décomposition est capitale pour un analyste cybersécurité :
    elle permet d'observer si les fausses alertes proviennent de la bureautique ('normal')
    ou des traitements par lots légitimes ('batch_legit') et ambigus ('ambiguous').

    Args:
        df_windows: DataFrame contenant 'activity_type' et 'label'.
        y_pred: Prédictions binaires alignées sur df_windows.

    Returns:
        pd.DataFrame: Bilan détaillé par profil d'activité.
    """
    if len(df_windows) != len(y_pred):
        raise ValueError("df_windows et y_pred doivent avoir la même longueur.")

    working_df = df_windows.copy()
    working_df["y_pred"] = np.asarray(y_pred, dtype=int)

    summary_rows = []
    for act_type, group in working_df.groupby("activity_type"):
        total = len(group)
        actual_positives = int((group["label"] == 1).sum())
        actual_negatives = int((group["label"] == 0).sum())

        pred_positives = int((group["y_pred"] == 1).sum())
        pred_negatives = int((group["y_pred"] == 0).sum())

        false_positives = int(((group["y_pred"] == 1) & (group["label"] == 0)).sum())
        false_negatives = int(((group["y_pred"] == 0) & (group["label"] == 1)).sum())
        true_positives = int(((group["y_pred"] == 1) & (group["label"] == 1)).sum())

        fpr = false_positives / actual_negatives if actual_negatives > 0 else 0.0
        recall = true_positives / actual_positives if actual_positives > 0 else 0.0

        summary_rows.append({
            "activity_type": act_type,
            "total_windows": total,
            "actual_suspects": actual_positives,
            "alerts_triggered": pred_positives,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "fpr": round(fpr, 4),
            "detection_rate": round(recall, 4),
        })

    return pd.DataFrame(summary_rows).set_index("activity_type")


def calculate_detection_delay(
    df_windows: pd.DataFrame,
    y_pred: np.ndarray,
) -> Dict[str, Any]:
    """Estime le délai de détection (MTTD) pour chaque scénario suspect.

    RÈGLE CHRONOLOGIQUE :
    Le délai correspond à la durée écoulée entre la première fenêtre d'une session
    malveillante et la première fenêtre ayant déclenché une alerte (y_pred=1).
    Si aucune alerte n'est déclenchée, l'attaque n'a pas été détectée à temps.

    Args:
        df_windows: DataFrame contenant 'scenario_id', 'session_id', 'label', 'window_start'.
        y_pred: Prédictions binaires associées.

    Returns:
        Dict[str, Any]: Statistiques du délai moyen de détection (en secondes).
    """
    working_df = df_windows.copy()
    working_df["y_pred"] = np.asarray(y_pred, dtype=int)
    working_df["window_start_dt"] = pd.to_datetime(working_df["window_start"], utc=True)

    # Filtrer les sessions ayant au moins une fenêtre malveillante (label=1)
    malicious_scenarios = working_df[working_df["label"] == 1]["scenario_id"].unique()

    delays = []
    undetected_count = 0

    for scn in malicious_scenarios:
        scn_windows = working_df[working_df["scenario_id"] == scn].sort_values("window_start_dt")
        session_start = scn_windows["window_start_dt"].min()

        # Première alerte déclenchée
        alerted = scn_windows[scn_windows["y_pred"] == 1]
        if not alerted.empty:
            first_alert_time = alerted["window_start_dt"].min()
            delay_sec = (first_alert_time - session_start).total_seconds()
            delays.append(max(0.0, delay_sec))
        else:
            undetected_count += 1

    mean_delay = float(np.mean(delays)) if delays else 0.0

    return {
        "malicious_scenarios_evaluated": len(malicious_scenarios),
        "scenarios_detected": len(delays),
        "scenarios_missed": undetected_count,
        "mean_delay_seconds": round(mean_delay, 2),
        "min_delay_seconds": round(float(np.min(delays)), 2) if delays else 0.0,
        "max_delay_seconds": round(float(np.max(delays)), 2) if delays else 0.0,
        "notes": (
            "Délai borné par le pas de quantification temporel de la fenêtre (10s). "
            "Un délai de 0.0s signifie une détection dès la première fenêtre active."
        ),
    }
