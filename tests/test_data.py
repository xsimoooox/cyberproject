"""Tests unitaires pour la génération, le chargement et la validation des données."""

from __future__ import annotations

import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import yaml

from src.data_generator import generate_dataset
from src.data_loader import load_events
from src.preprocessing import split_by_scenario, validate_events


@pytest.fixture
def sample_config() -> dict:
    """Fixture retournant une configuration représentative avec les 4 types d'activité."""
    return {
        "scenarios": [
            {
                "id": "SCN_NORM_001",
                "name": "Normal Test",
                "activity_type": "normal",
                "target_label": 0,
                "process_name": "word.exe",
                "duration_seconds": 20,
                "files_count": 3,
                "events_per_second_range": [1.0, 2.0],
                "write_ops_range": [1, 3],
                "event_types_prob": [0.1, 0.8, 0.1, 0.0],
                "extension_change_rate": 0.0,
                "source_extensions": [".docx"],
                "target_extensions": [".docx"],
            },
            {
                "id": "SCN_BATCH_001",
                "name": "Batch Test",
                "activity_type": "batch_legit",
                "target_label": 0,
                "process_name": "7z.exe",
                "duration_seconds": 20,
                "files_count": 10,
                "events_per_second_range": [2.0, 4.0],
                "write_ops_range": [2, 5],
                "event_types_prob": [0.1, 0.9, 0.0, 0.0],
                "extension_change_rate": 0.0,
                "source_extensions": [".txt"],
                "target_extensions": [".txt"],
            },
            {
                "id": "SCN_AMB_001",
                "name": "Ambiguous Test",
                "activity_type": "ambiguous",
                "target_label": 0,
                "process_name": "cleaner.exe",
                "duration_seconds": 15,
                "files_count": 5,
                "events_per_second_range": [1.0, 3.0],
                "write_ops_range": [1, 2],
                "event_types_prob": [0.0, 0.2, 0.0, 0.8],
                "extension_change_rate": 0.0,
                "source_extensions": [".tmp"],
                "target_extensions": [".tmp"],
            },
            {
                "id": "SCN_RW_001",
                "name": "Ransomware Test",
                "activity_type": "ransomware_like",
                "target_label": 1,
                "process_name": "crypt.exe",
                "duration_seconds": 25,
                "files_count": 15,
                "events_per_second_range": [3.0, 6.0],
                "write_ops_range": [5, 15],
                "event_types_prob": [0.05, 0.45, 0.5, 0.0],
                "extension_change_rate": 0.9,
                "source_extensions": [".docx", ".pdf"],
                "target_extensions": [".locked"],
            },
        ]
    }


def test_reproducibility_same_seed(sample_config: dict) -> None:
    """Vérifie que deux appels avec la même graine génèrent des DataFrames identiques."""
    df1 = generate_dataset(sample_config, seed=123)
    df2 = generate_dataset(sample_config, seed=123)

    pd.testing.assert_frame_equal(df1, df2)


def test_reproducibility_different_seed(sample_config: dict) -> None:
    """Vérifie que deux graines différentes génèrent des données distinctes."""
    df1 = generate_dataset(sample_config, seed=100)
    df2 = generate_dataset(sample_config, seed=200)

    # Les colonnes et la structure sont identiques, mais les valeurs temporelles/write_ops diffèrent
    with pytest.raises(AssertionError):
        pd.testing.assert_frame_equal(df1, df2)


def test_presence_of_all_four_activity_types(sample_config: dict) -> None:
    """Vérifie que les 4 types d'activité sont obligatoirement présents dans les données."""
    df = generate_dataset(sample_config, seed=42)
    present_types = set(df["activity_type"].unique())
    expected_types = {"normal", "batch_legit", "ambiguous", "ransomware_like"}

    assert expected_types.issubset(present_types), (
        f"Types manquants : {expected_types - present_types}"
    )


def test_label_and_activity_consistency(sample_config: dict) -> None:
    """Vérifie la stricte cohérence entre 'label' et 'activity_type'."""
    df = generate_dataset(sample_config, seed=42)

    # 'normal' et 'batch_legit' ne doivent JAMAIS avoir label=1
    normal_labels = df[df["activity_type"] == "normal"]["label"].unique()
    batch_labels = df[df["activity_type"] == "batch_legit"]["label"].unique()
    assert list(normal_labels) == [0], "Un événement normal a été étiqueté suspect !"
    assert list(batch_labels) == [0], "Un événement batch_legit a été étiqueté suspect !"

    # 'ransomware_like' doit TOUJOURS avoir label=1
    rw_labels = df[df["activity_type"] == "ransomware_like"]["label"].unique()
    assert list(rw_labels) == [1], "Un événement ransomware_like n'a pas été étiqueté suspect !"


def test_validation_rejects_missing_columns(sample_config: dict) -> None:
    """Vérifie que validate_events rejette un DataFrame auquel il manque des colonnes."""
    df = generate_dataset(sample_config, seed=42)
    incomplete_df = df.drop(columns=["write_ops", "event_type"])

    valid_df, rapport = validate_events(incomplete_df)
    assert not rapport["is_valid"]
    assert "write_ops" in rapport["missing_columns"]
    assert "event_type" in rapport["missing_columns"]
    assert valid_df.empty


def test_validation_filters_corrupted_rows(sample_config: dict) -> None:
    """Vérifie que validate_events détecte et filtre les lignes corrompues."""
    df = generate_dataset(sample_config, seed=42).copy()

    # Création délibérée d'anomalies
    # Ligne 0 : write_ops négatif (-5)
    df.loc[0, "write_ops"] = -5
    # Ligne 1 : event_type invalide
    df.loc[1, "event_type"] = "unauthorized_action"
    # Ligne 2 : doublon d'event_id
    df.loc[2, "event_id"] = df.loc[3, "event_id"]
    # Ligne 4 : PID négatif
    df.loc[4, "process_id"] = -100

    valid_df, rapport = validate_events(df)

    assert not rapport["is_valid"]
    assert rapport["rejected_rows_count"] >= 4
    assert len(valid_df) == len(df) - rapport["rejected_rows_count"]
    assert "invalid_write_ops" in rapport["errors"]
    assert "invalid_event_types" in rapport["errors"]
    assert "duplicate_event_ids" in rapport["errors"]
    assert "invalid_process_id" in rapport["errors"]


def test_split_by_scenario_no_leakage(sample_config: dict) -> None:
    """Vérifie qu'aucun scénario n'apparaît dans plus d'un ensemble (Train/Val/Test)."""
    # Générons avec un jeu de scénarios plus étendu pour le partitionnement
    extended_config = {"scenarios": sample_config["scenarios"] * 3}
    for idx, scn in enumerate(extended_config["scenarios"]):
        extended_config["scenarios"][idx] = dict(scn, id=f"SCN_EXT_{idx:02d}")

    df = generate_dataset(extended_config, seed=42)
    df_train, df_val, df_test = split_by_scenario(df, ratios=(0.5, 0.25, 0.25), seed=42)

    scenarios_train = set(df_train["scenario_id"].unique())
    scenarios_val = set(df_val["scenario_id"].unique())
    scenarios_test = set(df_test["scenario_id"].unique())

    # Intersection deux à deux strictement vide (AUCUNE fuite)
    assert len(scenarios_train.intersection(scenarios_val)) == 0
    assert len(scenarios_train.intersection(scenarios_test)) == 0
    assert len(scenarios_val.intersection(scenarios_test)) == 0
    assert len(scenarios_train) + len(scenarios_val) + len(scenarios_test) == df["scenario_id"].nunique()


def test_data_loader_csv_and_json(sample_config: dict) -> None:
    """Vérifie que load_events lit correctement à la fois le CSV et le JSON."""
    df_orig = generate_dataset(sample_config, seed=42)

    with tempfile.TemporaryDirectory() as tmpdir:
        csv_path = Path(tmpdir) / "events.csv"
        json_path = Path(tmpdir) / "events.json"

        df_orig.to_csv(csv_path, index=False)
        df_orig.to_json(json_path, orient="records", date_format="iso")

        loaded_csv = load_events(csv_path)
        loaded_json = load_events(json_path)

        assert len(loaded_csv) == len(df_orig)
        assert len(loaded_json) == len(df_orig)
        assert pd.api.types.is_datetime64_any_dtype(loaded_csv["timestamp"])
        assert pd.api.types.is_datetime64_any_dtype(loaded_json["timestamp"])
