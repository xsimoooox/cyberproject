"""Tests unitaires pour les modèles de détection, le scoring et l'évaluation."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from src.anomaly_detection import calibrate_threshold, decide, split_by_scenario
from src.evaluation import evaluate, evaluate_by_activity_type
from src.feature_engineering import AUTHORIZED_FEATURES, get_feature_matrix
from src.train_isolation_forest import score_if, train_if
from src.train_random_forest import get_feature_importances, score_rf, train_rf


@pytest.fixture
def sample_windows_dataset() -> pd.DataFrame:
    """Génère un jeu représentatif de fenêtres d'activité pour les tests."""
    records = []
    types = ["normal", "batch_legit", "ambiguous", "ransomware_like"]
    for scn_idx in range(12):
        act_type = types[scn_idx % len(types)]
        is_malicious = 1 if act_type == "ransomware_like" else 0
        scn_id = f"SCN_TEST_{scn_idx:02d}"

        for w_idx in range(5):
            records.append({
                "scenario_id": scn_id,
                "session_id": f"SES_{scn_id}_01",
                "process_id": 1000 + scn_idx,
                "process_name": "proc.exe",
                "window_start": f"2026-10-26T10:{scn_idx:02d}:{w_idx*10:02d}Z",
                "window_seconds": 10,
                # Features
                "files_modified": 60 if is_malicious else (50 if act_type == "batch_legit" else 2),
                "write_count": 300 if is_malicious else (250 if act_type == "batch_legit" else 5),
                "extension_change_count": 50 if is_malicious else 0,
                "unique_extensions": 3 if is_malicious else 1,
                "write_rate": 30.0 if is_malicious else (25.0 if act_type == "batch_legit" else 0.5),
                "ext_change_ratio": 0.8 if is_malicious else 0.0,
                "files_modified_delta": 0 if w_idx == 0 else (5 if is_malicious else 0),
                "label": is_malicious,
                "activity_type": act_type,
            })
    return pd.DataFrame(records)


def test_isolation_forest_output_shape_and_range(sample_windows_dataset: pd.DataFrame) -> None:
    """Vérifie la forme et la plage [0, 1] des scores d'Isolation Forest."""
    X_train = sample_windows_dataset[sample_windows_dataset["label"] == 0]
    pipeline = train_if(X_train, contamination=0.1, random_state=42, model_path=None)

    scores = score_if(pipeline, sample_windows_dataset)

    assert len(scores) == len(sample_windows_dataset)
    assert np.all(scores >= 0.0) and np.all(scores <= 1.0)
    assert scores.dtype == float


def test_random_forest_output_shape_and_range(sample_windows_dataset: pd.DataFrame) -> None:
    """Vérifie la forme et la plage [0, 1] des probabilités de Random Forest."""
    pipeline = train_rf(
        sample_windows_dataset,
        sample_windows_dataset["label"],
        random_state=42,
        model_path=None,
    )

    scores = score_rf(pipeline, sample_windows_dataset)

    assert len(scores) == len(sample_windows_dataset)
    assert np.all(scores >= 0.0) and np.all(scores <= 1.0)


def test_reproducibility_with_fixed_seed(sample_windows_dataset: pd.DataFrame) -> None:
    """Vérifie que la même graine produit des scores strictement identiques."""
    p1 = train_if(sample_windows_dataset, random_state=1234, model_path=None)
    s1 = score_if(p1, sample_windows_dataset)

    p2 = train_if(sample_windows_dataset, random_state=1234, model_path=None)
    s2 = score_if(p2, sample_windows_dataset)

    np.testing.assert_array_almost_equal(s1, s2, decimal=6)


def test_threshold_calibration_and_decision() -> None:
    """Vérifie que calibrate_threshold optimise le F1 et que decide est binaire."""
    scores_val = np.array([0.1, 0.2, 0.3, 0.7, 0.8, 0.9])
    y_val = np.array([0, 0, 0, 1, 1, 1])

    # Seuil optimal évident entre 0.3 et 0.7
    optimal_thresh = calibrate_threshold(scores_val, y_val, metric="f1")
    assert 0.25 <= optimal_thresh <= 0.75

    decisions = decide(scores_val, threshold=optimal_thresh)
    assert set(np.unique(decisions)).issubset({0, 1})
    assert np.array_equal(decisions, [0, 0, 0, 1, 1, 1])


def test_evaluation_metrics_hand_crafted() -> None:
    """Vérifie le calcul exact des métriques d'évaluation sur un cas manuel."""
    # TP=2, FP=1, FN=1, TN=2
    y_true = np.array([1, 1, 1, 0, 0, 0])
    y_pred = np.array([1, 1, 0, 1, 0, 0])

    metrics = evaluate(y_true, y_pred)

    assert metrics["precision"] == round(2 / (2 + 1), 4)  # 0.6667
    assert metrics["recall"] == round(2 / (2 + 1), 4)     # 0.6667
    assert metrics["false_positive_rate"] == round(1 / 3, 4)  # 0.3333
    assert metrics["specificity"] == round(2 / 3, 4)          # 0.6667
    assert metrics["confusion_matrix"]["tp"] == 2
    assert metrics["confusion_matrix"]["fp"] == 1
    assert metrics["confusion_matrix"]["fn"] == 1
    assert metrics["confusion_matrix"]["tn"] == 2


def test_evaluate_by_activity_type(sample_windows_dataset: pd.DataFrame) -> None:
    """Vérifie que l'évaluation par activity_type fonctionne sans erreur."""
    y_pred = sample_windows_dataset["label"].values  # Prédiction parfaite
    breakdown = evaluate_by_activity_type(sample_windows_dataset, y_pred)

    assert "ransomware_like" in breakdown.index
    assert "batch_legit" in breakdown.index
    assert "normal" in breakdown.index
    assert "ambiguous" in breakdown.index
    # Sur une prédiction parfaite, FPR de batch_legit doit être 0
    assert breakdown.loc["batch_legit", "false_positives"] == 0


def test_no_forbidden_columns_in_pipeline(sample_windows_dataset: pd.DataFrame) -> None:
    """Vérifie qu'aucune colonne interdite ne peut être injectée dans les modèles."""
    df_with_leak = sample_windows_dataset.copy()

    # Tentative d'entraînement avec inclusion de 'label'
    with pytest.raises(ValueError, match="Violation de sécurité ML"):
        get_feature_matrix(df_with_leak, requested_features=["files_modified", "label"])
