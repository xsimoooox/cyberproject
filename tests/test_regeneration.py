"""Tests de régénération contrôlée et d'intégrité sans fuite de labels."""

from __future__ import annotations

import tempfile
from pathlib import Path
import pandas as pd
import pytest

from src.data_generator_api import regenerate_synthetic_data
from src.event_source import CsvSource, SimulatedSource


def test_reproducibility_same_seed():
    with tempfile.TemporaryDirectory() as tmpdir:
        f1 = Path(tmpdir) / "events_1.csv"
        f2 = Path(tmpdir) / "events_2.csv"

        _, s1 = regenerate_synthetic_data(output_path=f1, seed=42, n_apps=5)
        _, s2 = regenerate_synthetic_data(output_path=f2, seed=42, n_apps=5)

        df1 = pd.read_csv(f1)
        df2 = pd.read_csv(f2)

        pd.testing.assert_frame_equal(df1, df2)
        assert s1["seed"] == s2["seed"]


def test_different_seed_different_data():
    with tempfile.TemporaryDirectory() as tmpdir:
        f1 = Path(tmpdir) / "events_1.csv"
        f2 = Path(tmpdir) / "events_2.csv"

        regenerate_synthetic_data(output_path=f1, seed=42, n_apps=5)
        regenerate_synthetic_data(output_path=f2, seed=999, n_apps=5)

        df1 = pd.read_csv(f1)
        df2 = pd.read_csv(f2)

        assert not df1.equals(df2)


def test_quiet_scenario_has_no_ransomware():
    with tempfile.TemporaryDirectory() as tmpdir:
        out = Path(tmpdir) / "events_quiet.csv"
        _, summary = regenerate_synthetic_data(
            output_path=out,
            seed=42,
            n_apps=6,
            scenario_preset="quiet",
        )
        df = pd.read_csv(out)
        assert "ransomware_like" not in df["activity_type"].values
        assert (df["label"] == 0).all()


def test_backup_creation_on_overwrite():
    with tempfile.TemporaryDirectory() as tmpdir:
        out = Path(tmpdir) / "events.csv"
        # Première passe
        regenerate_synthetic_data(output_path=out, seed=1, n_apps=3)
        assert out.exists()

        # Deuxième passe (doit créer data/backup/)
        _, summary = regenerate_synthetic_data(output_path=out, seed=2, n_apps=3)
        assert summary["backup_path"] is not None
        assert Path(summary["backup_path"]).exists()


def test_csv_source_validation():
    with tempfile.TemporaryDirectory() as tmpdir:
        bad_csv = Path(tmpdir) / "bad.csv"
        bad_csv.write_text("col1,col2\n1,2", encoding="utf-8")
        with pytest.raises(ValueError):
            CsvSource(bad_csv)
