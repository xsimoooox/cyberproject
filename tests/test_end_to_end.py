"""
tests/test_end_to_end.py
------------------------
Test de bout en bout (integration) : verifie que toute la chaine pipeline
fonctionne de la generation jusqu a la production d alertes.
Aucun modele pre-entraine requis — tout est entraine ici sur donnees minimales.

Interfaces reelles verifiees :
  generate_dataset(config, seed) -> DataFrame
  validate_events(df) -> (DataFrame, dict)
  build_windows(df, window_seconds) -> DataFrame
  split_by_scenario(df, ratios, seed) -> (train_df, val_df, test_df)
  train_if(X, contamination, random_state, model_path) -> Pipeline
  score_if(model, X) -> ndarray [0,1]
  train_rf(X, y, random_state, model_path) -> Pipeline
  score_rf(model, X) -> ndarray [0,1]
  calibrate_threshold(scores, y, target_fpr) -> float
  decide(scores, threshold) -> ndarray {0,1}
  build_alerts(windows, if_scores, rf_scores, include_normal) -> List[Alert]
  summarize_alerts(alerts) -> dict
  alerts_to_dataframe(alerts) -> DataFrame
"""

import sys
from pathlib import Path
import numpy as np
import pandas as pd
import pytest
import yaml

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from data_generator import generate_dataset
from preprocessing import validate_events
from feature_engineering import build_windows, get_feature_matrix
from anomaly_detection import split_by_scenario, calibrate_threshold, decide
from train_isolation_forest import train_if, score_if
from train_random_forest import train_rf, score_rf
from alert_engine import build_alerts, summarize_alerts, alerts_to_dataframe


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_config(n: int = 30) -> dict:
    cfg_path = ROOT / "configs" / "scenarios.yaml"
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    return {"scenarios": cfg["scenarios"][:n]}


def _to_array(X) -> np.ndarray:
    """Convertit un DataFrame ou ndarray en ndarray."""
    return X.values if hasattr(X, "values") else np.asarray(X)


# ---------------------------------------------------------------------------
# Fixture commune
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def pipeline_data():
    """Genere, valide, fenetre et decoupe les donnees pour les tests."""
    cfg = _load_config(n=30)

    events = generate_dataset(cfg, seed=0)
    assert len(events) > 0

    events_clean, _ = validate_events(events)
    assert len(events_clean) > 0

    windows = build_windows(events_clean, window_seconds=10)
    assert len(windows) > 0
    assert "label" in windows.columns

    train_df, val_df, test_df = split_by_scenario(windows, ratios=(0.6, 0.2, 0.2), seed=0)

    if "scenario_id" in train_df.columns:
        tr_sc = set(train_df["scenario_id"].unique())
        te_sc = set(test_df["scenario_id"].unique())
        assert tr_sc.isdisjoint(te_sc), "Fuite de donnees train/test"

    return {"events": events_clean, "windows": windows,
            "train": train_df, "val": val_df, "test": test_df}


# ---------------------------------------------------------------------------
# Etape 1 : Generation et validation
# ---------------------------------------------------------------------------

class TestGenerationAndValidation:
    def test_required_columns(self, pipeline_data):
        required = {"session_id", "process_id", "timestamp", "activity_type", "label"}
        missing = required - set(pipeline_data["events"].columns)
        assert not missing, f"Colonnes manquantes : {missing}"

    def test_binary_labels(self, pipeline_data):
        labels = set(pipeline_data["events"]["label"].unique())
        assert labels.issubset({0, 1})

    def test_timestamps_parseable(self, pipeline_data):
        ts = pd.to_datetime(pipeline_data["events"]["timestamp"], utc=True, errors="coerce")
        assert ts.notna().all()

    def test_activity_types_present(self, pipeline_data):
        assert len(pipeline_data["events"]["activity_type"].unique()) >= 1


# ---------------------------------------------------------------------------
# Etape 2 : Feature engineering
# ---------------------------------------------------------------------------

class TestFeatureEngineering:
    def test_feature_columns_present(self, pipeline_data):
        expected = {"write_count", "ext_change_ratio", "files_modified",
                    "unique_extensions", "write_rate", "files_modified_delta"}
        missing = expected - set(pipeline_data["windows"].columns)
        assert not missing, f"Features manquantes : {missing}"

    def test_no_nan_in_matrix(self, pipeline_data):
        X = _to_array(get_feature_matrix(pipeline_data["windows"]))
        assert not np.isnan(X).any(), "Des NaN persistent dans la matrice de features"

    def test_matrix_shape(self, pipeline_data):
        X = _to_array(get_feature_matrix(pipeline_data["windows"]))
        assert X.shape[0] == len(pipeline_data["windows"])
        assert X.shape[1] == 7, f"Attendu 7 features, obtenu {X.shape[1]}"

    def test_window_labels_binary(self, pipeline_data):
        assert set(pipeline_data["windows"]["label"].unique()).issubset({0, 1})


# ---------------------------------------------------------------------------
# Etape 3 : Isolation Forest (fonction-niveau, pas de fixture de classe)
# ---------------------------------------------------------------------------

def test_if_scores_in_range(pipeline_data):
    """Les scores IF doivent etre dans [0, 1]."""
    X_tr = get_feature_matrix(pipeline_data["train"])
    X_te = get_feature_matrix(pipeline_data["test"])
    model = train_if(X_tr, contamination=0.15, random_state=0, model_path=None)
    s = score_if(model, X_te)
    assert _to_array(s).min() >= 0.0 and _to_array(s).max() <= 1.0


def test_if_decisions_binary(pipeline_data):
    X_tr = get_feature_matrix(pipeline_data["train"])
    X_v  = get_feature_matrix(pipeline_data["val"])
    X_te = get_feature_matrix(pipeline_data["test"])
    y_v  = pipeline_data["val"]["label"].values
    model = train_if(X_tr, contamination=0.15, random_state=0, model_path=None)
    thr = calibrate_threshold(score_if(model, X_v), y_v)
    dec = decide(score_if(model, X_te), thr)
    assert set(dec).issubset({0, 1})


def test_if_threshold_positive(pipeline_data):
    X_tr = get_feature_matrix(pipeline_data["train"])
    X_v  = get_feature_matrix(pipeline_data["val"])
    y_v  = pipeline_data["val"]["label"].values
    model = train_if(X_tr, contamination=0.15, random_state=0, model_path=None)
    thr = calibrate_threshold(score_if(model, X_v), y_v)
    assert thr > 0.0


# ---------------------------------------------------------------------------
# Etape 3 : Random Forest
# ---------------------------------------------------------------------------

def test_rf_scores_in_range(pipeline_data):
    X_tr = get_feature_matrix(pipeline_data["train"])
    y_tr = pipeline_data["train"]["label"].values
    X_te = get_feature_matrix(pipeline_data["test"])
    model = train_rf(X_tr, y_tr, random_state=0, model_path=None)
    s = score_rf(model, X_te)
    assert _to_array(s).min() >= 0.0 and _to_array(s).max() <= 1.0


def test_rf_decisions_binary(pipeline_data):
    X_tr = get_feature_matrix(pipeline_data["train"])
    y_tr = pipeline_data["train"]["label"].values
    X_v  = get_feature_matrix(pipeline_data["val"])
    X_te = get_feature_matrix(pipeline_data["test"])
    y_v  = pipeline_data["val"]["label"].values
    model = train_rf(X_tr, y_tr, random_state=0, model_path=None)
    thr = calibrate_threshold(score_rf(model, X_v), y_v)
    dec = decide(score_rf(model, X_te), thr)
    assert set(dec).issubset({0, 1})


# ---------------------------------------------------------------------------
# Etape 4 : Moteur d alertes
# ---------------------------------------------------------------------------

def test_alerts_produced(pipeline_data):
    n = len(pipeline_data["test"])
    rng = np.random.default_rng(42)
    alerts = build_alerts(
        pipeline_data["test"],
        if_scores=rng.uniform(0.0, 1.0, n),
        rf_scores=rng.uniform(0.0, 1.0, n),
        include_normal=True,
    )
    assert len(alerts) > 0


def test_alerts_valid_severity(pipeline_data):
    n = len(pipeline_data["test"])
    rng = np.random.default_rng(42)
    alerts = build_alerts(
        pipeline_data["test"],
        if_scores=rng.uniform(0.0, 1.0, n),
        include_normal=True,
    )
    valid = {"normal", "a investiguer", "anormal"}
    assert all(a.severity in valid for a in alerts)


def test_alerts_summary_consistent(pipeline_data):
    n = len(pipeline_data["test"])
    rng = np.random.default_rng(42)
    alerts = build_alerts(
        pipeline_data["test"],
        if_scores=rng.uniform(0.0, 1.0, n),
        include_normal=True,
    )
    s = summarize_alerts(alerts)
    assert s["total"] == len(alerts)
    assert s["anomaly"] + s["investigate"] + s["normal"] == s["total"]


def test_alerts_dataframe_export(pipeline_data):
    n = len(pipeline_data["test"])
    rng = np.random.default_rng(42)
    alerts = build_alerts(
        pipeline_data["test"],
        if_scores=rng.uniform(0.0, 1.0, n),
        include_normal=True,
    )
    df = alerts_to_dataframe(alerts)
    assert not df.empty and "model_score" in df.columns


# ---------------------------------------------------------------------------
# Smoke test bout en bout complet
# ---------------------------------------------------------------------------

def test_full_pipeline_smoke(pipeline_data):
    """Smoke test : generation -> IF -> alertes, sans modele pre-entraine."""
    X_tr = get_feature_matrix(pipeline_data["train"])
    X_te = get_feature_matrix(pipeline_data["test"])

    model  = train_if(X_tr, contamination=0.15, random_state=42, model_path=None)
    scores = score_if(model, X_te)
    s_arr  = _to_array(scores)

    assert s_arr.shape == (len(pipeline_data["test"]),)
    assert 0.0 <= s_arr.min() and s_arr.max() <= 1.0

    alerts = build_alerts(pipeline_data["test"], if_scores=s_arr, include_normal=True)
    s = summarize_alerts(alerts)
    assert s["total"] == len(alerts)

    for a in alerts:
        if a.severity == "anormal":
            assert a.model_score >= 0.45 or len(a.reasons) >= 1
