"""
tests/test_alerts.py
--------------------
Tests unitaires pour src/alert_engine.py.

Verifie :
  - Coherence de la severite selon score et regles
  - Raisons correspondant aux features reellement depassees
  - Alerte vide si rien de suspect (score bas, aucune regle)
  - Filtres et resume
  - Gestion des entrees vides ou invalides
"""

import sys
from pathlib import Path
import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from alert_engine import (
    Alert,
    AlertReason,
    _check_rules,
    _assign_severity,
    _combine_scores,
    build_alerts,
    alerts_to_dataframe,
    filter_alerts,
    summarize_alerts,
    THRESHOLD_WRITE_COUNT_HIGH,
    THRESHOLD_EXT_CHANGE_HIGH,
    SCORE_THRESHOLD_INVESTIGATE,
    SCORE_THRESHOLD_ANOMALY,
)


# ---------------------------------------------------------------------------
# Helpers de fabrication de fenetres
# ---------------------------------------------------------------------------

def _make_window(**kwargs) -> pd.DataFrame:
    """Cree un DataFrame d'une fenetre avec des valeurs par defaut normales."""
    defaults = {
        "session_id": "s1",
        "process_id": 1234,
        "process_name": "test.exe",
        "window_start": "2024-01-01T00:00:00Z",
        "window_end": "2024-01-01T00:00:10Z",
        "write_count": 2,
        "ext_change_ratio": 0.0,
        "files_modified": 1,
        "unique_extensions": 1,
        "write_rate": 0.2,
        "files_modified_delta": 0,
        "extension_change_count": 0,
        "label": 0,
    }
    defaults.update(kwargs)
    return pd.DataFrame([defaults])


# ---------------------------------------------------------------------------
# Tests : _check_rules
# ---------------------------------------------------------------------------

class TestCheckRules:
    def test_no_rules_normal_window(self):
        """Aucune regle ne doit se declencher pour une fenetre normale."""
        row = _make_window().iloc[0]
        reasons = _check_rules(row)
        assert reasons == [], f"Attendu 0 raison, obtenu {len(reasons)}"

    def test_high_write_count_triggers_rule(self):
        """La regle write_count doit se declencher quand le seuil est depasse."""
        row = _make_window(write_count=THRESHOLD_WRITE_COUNT_HIGH + 1).iloc[0]
        reasons = _check_rules(row)
        features_triggered = [r.feature for r in reasons]
        assert "write_count" in features_triggered

    def test_high_ext_change_triggers_rule(self):
        """La regle ext_change_ratio doit se declencher au-dessus du seuil."""
        row = _make_window(ext_change_ratio=THRESHOLD_EXT_CHANGE_HIGH + 0.1).iloc[0]
        reasons = _check_rules(row)
        features_triggered = [r.feature for r in reasons]
        assert "ext_change_ratio" in features_triggered

    def test_observed_value_matches_feature(self):
        """La valeur observee dans la raison doit correspondre a la valeur reelle."""
        wc = 55.0
        row = _make_window(write_count=wc).iloc[0]
        reasons = _check_rules(row)
        wc_reasons = [r for r in reasons if r.feature == "write_count"]
        assert len(wc_reasons) >= 1
        assert wc_reasons[0].observed == wc


# ---------------------------------------------------------------------------
# Tests : _assign_severity
# ---------------------------------------------------------------------------

class TestAssignSeverity:
    def test_normal_low_score_no_rules(self):
        sev = _assign_severity(model_score=0.1, nb_rules_triggered=0)
        assert sev == "normal"

    def test_investigate_mid_score(self):
        sev = _assign_severity(model_score=SCORE_THRESHOLD_INVESTIGATE + 0.01, nb_rules_triggered=0)
        assert sev == "a investiguer"

    def test_anomaly_high_score(self):
        sev = _assign_severity(model_score=SCORE_THRESHOLD_ANOMALY + 0.01, nb_rules_triggered=0)
        assert sev == "anormal"

    def test_anomaly_mid_score_plus_multiple_rules(self):
        sev = _assign_severity(model_score=SCORE_THRESHOLD_INVESTIGATE + 0.01, nb_rules_triggered=2)
        assert sev == "anormal"

    def test_investigate_one_rule_low_score(self):
        sev = _assign_severity(model_score=0.1, nb_rules_triggered=1)
        assert sev == "a investiguer"


# ---------------------------------------------------------------------------
# Tests : _combine_scores
# ---------------------------------------------------------------------------

class TestCombineScores:
    def test_combined_weighted(self):
        score, source = _combine_scores(0.5, 0.8)
        assert source == "combined"
        expected = 0.4 * 0.5 + 0.6 * 0.8
        assert abs(score - expected) < 1e-6

    def test_only_if(self):
        score, source = _combine_scores(0.6, None)
        assert source == "isolation_forest"
        assert abs(score - 0.6) < 1e-6

    def test_only_rf(self):
        score, source = _combine_scores(None, 0.7)
        assert source == "random_forest"

    def test_no_score(self):
        score, source = _combine_scores(None, None)
        assert score == 0.0
        assert source == "none"

    def test_clipped_to_one(self):
        score, _ = _combine_scores(1.5, 0.9)
        assert score <= 1.0


# ---------------------------------------------------------------------------
# Tests : build_alerts
# ---------------------------------------------------------------------------

class TestBuildAlerts:
    def test_empty_windows_returns_empty(self):
        """Un DataFrame vide retourne une liste vide."""
        result = build_alerts(pd.DataFrame())
        assert result == []

    def test_normal_window_excluded_by_default(self):
        """Une fenetre normale est exclue par defaut (include_normal=False)."""
        windows = _make_window(write_count=1, ext_change_ratio=0.0)
        if_scores = np.array([0.1])
        rf_scores = np.array([0.05])
        result = build_alerts(windows, if_scores=if_scores, rf_scores=rf_scores, include_normal=False)
        assert all(a.severity != "normal" for a in result)

    def test_normal_window_included_when_flag(self):
        """include_normal=True retourne aussi les alertes normales."""
        windows = _make_window(write_count=1, ext_change_ratio=0.0)
        if_scores = np.array([0.05])
        rf_scores = np.array([0.05])
        result = build_alerts(windows, if_scores=if_scores, rf_scores=rf_scores, include_normal=True)
        assert len(result) == 1
        assert result[0].severity == "normal"

    def test_suspicious_window_gets_investigate_or_anomaly(self):
        """Une fenetre avec ecriture elevee et score modere doit etre signalee."""
        windows = _make_window(write_count=60, ext_change_ratio=0.8, files_modified=15)
        if_scores = np.array([0.6])
        rf_scores = np.array([0.75])
        result = build_alerts(windows, if_scores=if_scores, rf_scores=rf_scores, include_normal=True)
        assert len(result) == 1
        assert result[0].severity in ("a investiguer", "anormal")

    def test_reasons_only_for_exceeded_features(self):
        """Les raisons n'apparaissent que pour les features reellement depassees."""
        windows = _make_window(write_count=2, ext_change_ratio=0.9, files_modified=1)
        if_scores = np.array([0.8])
        result = build_alerts(windows, if_scores=if_scores, include_normal=True)
        if result:
            for r in result[0].reasons:
                assert r.feature == "ext_change_ratio", (
                    f"Feature inattendue : {r.feature}"
                )

    def test_score_mismatch_raises(self):
        """Une longueur incorrecte de scores doit lever ValueError."""
        windows = _make_window()
        with pytest.raises(ValueError):
            build_alerts(windows, if_scores=np.array([0.5, 0.6]))

    def test_sorted_by_score_descending(self):
        """Les alertes doivent etre triees par score decroissant."""
        rows = [
            _make_window(write_count=5, process_id=1),
            _make_window(write_count=60, ext_change_ratio=0.8, process_id=2),
        ]
        windows = pd.concat(rows, ignore_index=True)
        if_scores = np.array([0.2, 0.9])
        rf_scores = np.array([0.2, 0.9])
        result = build_alerts(windows, if_scores=if_scores, rf_scores=rf_scores, include_normal=True)
        scores = [a.model_score for a in result]
        assert scores == sorted(scores, reverse=True)


# ---------------------------------------------------------------------------
# Tests : filter_alerts et summarize_alerts
# ---------------------------------------------------------------------------

class TestFilterAndSummarize:
    def _sample_alerts(self):
        windows = pd.concat([
            _make_window(write_count=60, ext_change_ratio=0.8, process_id=1, session_id="s1"),
            _make_window(write_count=25, process_id=2, session_id="s2"),
            _make_window(write_count=1, process_id=3, session_id="s1"),
        ], ignore_index=True)
        if_scores = np.array([0.9, 0.5, 0.1])
        rf_scores = np.array([0.9, 0.5, 0.05])
        return build_alerts(windows, if_scores=if_scores, rf_scores=rf_scores, include_normal=True)

    def test_filter_by_severity(self):
        alerts = self._sample_alerts()
        anomalous = filter_alerts(alerts, severity="anormal")
        assert all(a.severity == "anormal" for a in anomalous)

    def test_filter_by_min_score(self):
        alerts = self._sample_alerts()
        high = filter_alerts(alerts, min_score=0.8)
        assert all(a.model_score >= 0.8 for a in high)

    def test_filter_by_session(self):
        alerts = self._sample_alerts()
        s1 = filter_alerts(alerts, session_id="s1")
        assert all(a.session_id == "s1" for a in s1)

    def test_summarize_counts(self):
        alerts = self._sample_alerts()
        s = summarize_alerts(alerts)
        assert s["total"] == len(alerts)
        assert s["anomaly"] + s["investigate"] + s["normal"] == s["total"]

    def test_summarize_empty(self):
        s = summarize_alerts([])
        assert s["total"] == 0

    def test_alerts_to_dataframe_schema(self):
        alerts = self._sample_alerts()
        df = alerts_to_dataframe(alerts)
        required = {"alert_id", "severity", "model_score", "process_name"}
        assert required.issubset(set(df.columns))

    def test_alerts_to_dataframe_empty(self):
        df = alerts_to_dataframe([])
        assert df.empty
        assert "alert_id" in df.columns
