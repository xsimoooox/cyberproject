"""Tests unitaires pour le fenêtrage temporel et le feature engineering."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from src.anomaly_detection import split_by_scenario
from src.feature_engineering import (
    AUTHORIZED_FEATURES,
    FORBIDDEN_COLUMNS,
    build_windows,
    get_feature_matrix,
    safe_divide,
)


def test_safe_divide() -> None:
    """Vérifie le comportement sécurisé de la division."""
    assert safe_divide(10.0, 2.0) == 5.0
    assert safe_divide(10.0, 0.0, default=0.0) == 0.0
    assert safe_divide(5.0, np.nan, default=-1.0) == -1.0
    assert safe_divide(5.0, np.inf, default=0.0) == 0.0


def test_hand_crafted_window_metrics() -> None:
    """Test sur un scénario calculé à la main avec valeurs attendues exactes.

    Contexte du test :
    Session 1, Processus 1001 (winword.exe), Scénario SCN_01.
    Durée de fenêtre = 10s.
    Événements :
    - t=0s  : file_create, target_file='f1', none -> .docx, write_ops=1, label=0
    - t=2s  : file_write,  target_file='f1', .docx -> .docx, write_ops=5, label=0
    - t=4s  : file_rename, target_file='f2', .docx -> .locked, write_ops=1, label=1
    - t=12s (Fenêtre 2) : file_write, target_file='f1', .locked -> .locked, write_ops=10, label=1
    """
    hand_crafted_events = pd.DataFrame([
        {
            "event_id": "evt_01",
            "timestamp": "2026-10-26T08:00:00Z",
            "scenario_id": "SCN_TEST",
            "session_id": "SES_TEST_01",
            "process_name": "winword.exe",
            "process_id": 1001,
            "target_file": "f1",
            "event_type": "file_create",
            "extension_before": "none",
            "extension_after": ".docx",
            "write_ops": 1,
            "label": 0,
            "activity_type": "ambiguous",
        },
        {
            "event_id": "evt_02",
            "timestamp": "2026-10-26T08:00:02Z",
            "scenario_id": "SCN_TEST",
            "session_id": "SES_TEST_01",
            "process_name": "winword.exe",
            "process_id": 1001,
            "target_file": "f1",
            "event_type": "file_write",
            "extension_before": ".docx",
            "extension_after": ".docx",
            "write_ops": 5,
            "label": 0,
            "activity_type": "ambiguous",
        },
        {
            "event_id": "evt_03",
            "timestamp": "2026-10-26T08:00:04Z",
            "scenario_id": "SCN_TEST",
            "session_id": "SES_TEST_01",
            "process_name": "winword.exe",
            "process_id": 1001,
            "target_file": "f2",
            "event_type": "file_rename",
            "extension_before": ".docx",
            "extension_after": ".locked",
            "write_ops": 1,
            "label": 1,
            "activity_type": "ambiguous",
        },
        # Deuxième fenêtre (offset 12s >= 10s)
        {
            "event_id": "evt_04",
            "timestamp": "2026-10-26T08:00:12Z",
            "scenario_id": "SCN_TEST",
            "session_id": "SES_TEST_01",
            "process_name": "winword.exe",
            "process_id": 1001,
            "target_file": "f1",
            "event_type": "file_write",
            "extension_before": ".locked",
            "extension_after": ".locked",
            "write_ops": 10,
            "label": 1,
            "activity_type": "ambiguous",
        },
    ])

    windows = build_windows(hand_crafted_events, window_seconds=10)

    assert len(windows) == 2, f"Attendu 2 fenêtres, obtenu {len(windows)}"

    # Vérification Fenêtre 1 (0s à 10s)
    w1 = windows.iloc[0]
    assert w1["files_modified"] == 2  # f1 et f2
    assert w1["write_count"] == 7     # 1 + 5 + 1
    assert w1["extension_change_count"] == 1  # f2 : .docx -> .locked
    assert w1["unique_extensions"] == 2      # .docx et .locked ('none' exclu)
    assert w1["write_rate"] == 0.7            # 7 / 10
    assert w1["ext_change_ratio"] == 0.5      # 1 / 2
    assert w1["files_modified_delta"] == 0   # Première fenêtre du processus
    assert w1["label"] == 1                  # Présence d'un événement avec label=1

    # Vérification Fenêtre 2 (10s à 20s)
    w2 = windows.iloc[1]
    assert w2["files_modified"] == 1  # f1
    assert w2["write_count"] == 10    # 10
    assert w2["extension_change_count"] == 0
    assert w2["unique_extensions"] == 1  # .locked
    assert w2["write_rate"] == 1.0       # 10 / 10
    assert w2["ext_change_ratio"] == 0.0 # 0 / 1
    assert w2["files_modified_delta"] == -1  # 1 - 2 = -1
    assert w2["label"] == 1


def test_single_event_window() -> None:
    """Vérifie le traitement d'une fenêtre contenant un événement unique."""
    single_event = pd.DataFrame([{
        "event_id": "evt_01",
        "timestamp": "2026-10-26T12:00:00Z",
        "scenario_id": "SCN_01",
        "session_id": "SES_01",
        "process_name": "proc.exe",
        "process_id": 42,
        "event_type": "file_write",
        "extension_before": ".txt",
        "extension_after": ".txt",
        "write_ops": 3,
        "label": 0,
        "activity_type": "normal",
    }])

    windows = build_windows(single_event, window_seconds=10)
    assert len(windows) == 1
    w = windows.iloc[0]
    assert w["files_modified"] == 1
    assert w["write_count"] == 3
    assert w["files_modified_delta"] == 0
    assert w["ext_change_ratio"] == 0.0
    assert w["write_rate"] == 0.3


def test_empty_dataframe_handling() -> None:
    """Vérifie la robustesse face à un DataFrame vide."""
    empty_df = pd.DataFrame()
    windows = build_windows(empty_df, window_seconds=10)
    assert windows.empty
    assert "files_modified" in windows.columns


def test_reproducibility_of_windowing() -> None:
    """Vérifie que deux appels successifs produisent des fenêtres identiques."""
    df = pd.DataFrame([
        {
            "event_id": f"evt_{i}",
            "timestamp": f"2026-10-26T10:00:{i:02d}Z",
            "scenario_id": "SCN_01",
            "session_id": "SES_01",
            "process_name": "proc.exe",
            "process_id": 100,
            "event_type": "file_write",
            "extension_before": ".pdf",
            "extension_after": ".pdf",
            "write_ops": i,
            "label": 0,
            "activity_type": "normal",
        }
        for i in range(15)
    ])

    w1 = build_windows(df, window_seconds=10)
    w2 = build_windows(df, window_seconds=10)
    pd.testing.assert_frame_equal(w1, w2)


def test_get_feature_matrix_authorized_only() -> None:
    """Vérifie que get_feature_matrix ne renvoie strictement que les 7 features autorisées."""
    sample_windows = pd.DataFrame({
        "scenario_id": ["SCN_01"],
        "session_id": ["SES_01"],
        "process_id": [100],
        "process_name": ["malware.exe"],
        "window_start": ["2026-10-26T10:00:00Z"],
        "window_seconds": [10],
        "files_modified": [5],
        "write_count": [25],
        "extension_change_count": [4],
        "unique_extensions": [2],
        "write_rate": [2.5],
        "ext_change_ratio": [0.8],
        "files_modified_delta": [2],
        "label": [1],
        "activity_type": ["ransomware_like"],
    })

    X = get_feature_matrix(sample_windows)

    # 1. Vérification des colonnes exactes
    assert list(X.columns) == AUTHORIZED_FEATURES
    assert len(X.columns) == 7

    # 2. Vérification de l'absence totale de colonnes interdites
    for forbidden in FORBIDDEN_COLUMNS:
        assert forbidden not in X.columns


def test_get_feature_matrix_rejects_forbidden_columns() -> None:
    """Vérifie qu'une tentative d'extraction de colonnes interdites lève une ValueError."""
    sample_windows = pd.DataFrame({
        "files_modified": [5],
        "write_count": [25],
        "extension_change_count": [4],
        "unique_extensions": [2],
        "write_rate": [2.5],
        "ext_change_ratio": [0.8],
        "files_modified_delta": [2],
        "label": [1],
        "process_name": ["bad.exe"],
    })

    with pytest.raises(ValueError, match="Violation de sécurité ML"):
        get_feature_matrix(sample_windows, requested_features=["files_modified", "label"])

    with pytest.raises(ValueError, match="Violation de sécurité ML"):
        get_feature_matrix(sample_windows, requested_features=["process_name"])


def test_split_by_scenario_stratified_no_leakage() -> None:
    """Vérifie la stratification par activity_type et l'étanchéité stricte des scénarios."""
    # Création de 12 scénarios : 3 normal, 3 batch_legit, 3 ambiguous, 3 ransomware_like
    data = []
    types = ["normal", "batch_legit", "ambiguous", "ransomware_like"]
    for t_idx, act_type in enumerate(types):
        for s_idx in range(3):
            scn_id = f"SCN_{act_type.upper()}_{s_idx:02d}"
            for i in range(4):
                data.append({
                    "scenario_id": scn_id,
                    "activity_type": act_type,
                    "value": i,
                })

    df = pd.DataFrame(data)
    df_train, df_val, df_test = split_by_scenario(df, ratios=(0.5, 0.25, 0.25), seed=42)

    train_scenarios = set(df_train["scenario_id"].unique())
    val_scenarios = set(df_val["scenario_id"].unique())
    test_scenarios = set(df_test["scenario_id"].unique())

    # Aucune intersection
    assert len(train_scenarios.intersection(val_scenarios)) == 0
    assert len(train_scenarios.intersection(test_scenarios)) == 0
    assert len(val_scenarios.intersection(test_scenarios)) == 0

    # Totalité préservée
    total_split = len(train_scenarios) + len(val_scenarios) + len(test_scenarios)
    assert total_split == df["scenario_id"].nunique()

    # Stratification : chaque ensemble doit contenir des scénarios de chaque type
    assert df_train["activity_type"].nunique() == 4
    assert df_val["activity_type"].nunique() == 4
    assert df_test["activity_type"].nunique() == 4
