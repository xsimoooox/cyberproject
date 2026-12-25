"""
src/alert_engine.py
-------------------
Moteur d'alertes explicables pour la detection de comportements anormaux.

Responsabilite : combiner les scores des modeles ML avec des regles lisibles
par un humain pour produire des alertes structurees, graduees et justifiees.

IMPORTANT : une alerte n'est JAMAIS une preuve d'attaque confirmee.
Le systeme emet des SIGNAUX d'investigation, pas des verdicts.
"""

from __future__ import annotations

import uuid
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Optional
import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constantes de seuils pour les regles lisibles
# ---------------------------------------------------------------------------

THRESHOLD_WRITE_COUNT_HIGH: int = 20
THRESHOLD_WRITE_COUNT_VERY_HIGH: int = 50
THRESHOLD_EXT_CHANGE_HIGH: float = 0.4
THRESHOLD_EXT_CHANGE_VERY_HIGH: float = 0.7
THRESHOLD_FILES_MODIFIED: int = 10
THRESHOLD_UNIQUE_EXT: int = 5
THRESHOLD_WRITE_RATE_HIGH: float = 5.0
THRESHOLD_DELTA_HIGH: int = 8

SCORE_THRESHOLD_INVESTIGATE: float = 0.45
SCORE_THRESHOLD_ANOMALY: float = 0.70

# ---------------------------------------------------------------------------
# Structures de donnees
# ---------------------------------------------------------------------------


@dataclass
class AlertReason:
    """Une raison individuelle justifiant le niveau de severite."""
    feature: str
    observed: float
    threshold: float
    message: str


@dataclass
class Alert:
    """
    Alerte structuree produite pour une fenetre temporelle suspecte.
    """
    alert_id: str
    timestamp: str
    session_id: str
    process_id: int
    process_name: str
    window_start: str
    window_end: str
    severity: str
    model_score: float
    score_source: str
    reasons: List[AlertReason]
    evidence: dict
    recommendation: str
    label_true: Optional[int] = None

    def to_dict(self) -> dict:
        return asdict(self)

    def to_flat_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "process_id": self.process_id,
            "process_name": self.process_name,
            "severity": self.severity,
            "model_score": round(self.model_score, 4),
            "score_source": self.score_source,
            "nb_reasons": len(self.reasons),
            "reasons_text": " | ".join(r.message for r in self.reasons),
            "recommendation": self.recommendation,
            "label_true": self.label_true,
        }


# ---------------------------------------------------------------------------
# Fonctions internes
# ---------------------------------------------------------------------------


def _check_rules(row: pd.Series) -> List[AlertReason]:
    """Evalue les regles heuristiques sur une fenetre agregee."""
    reasons: List[AlertReason] = []

    write_count = float(row.get("write_count", 0))
    ext_change_ratio = float(row.get("ext_change_ratio", 0.0))
    files_modified = float(row.get("files_modified", 0))
    unique_extensions = float(row.get("unique_extensions", 0))
    write_rate = float(row.get("write_rate", 0.0))
    files_modified_delta = float(row.get("files_modified_delta", 0))

    if write_count >= THRESHOLD_WRITE_COUNT_VERY_HIGH:
        reasons.append(AlertReason(
            feature="write_count",
            observed=write_count,
            threshold=THRESHOLD_WRITE_COUNT_VERY_HIGH,
            message=(
                f"Volume d'ecritures tres eleve : {int(write_count)} operations "
                f"(seuil : {THRESHOLD_WRITE_COUNT_VERY_HIGH}). "
                "Un ransomware chiffre typiquement un grand nombre de fichiers."
            ),
        ))
    elif write_count >= THRESHOLD_WRITE_COUNT_HIGH:
        reasons.append(AlertReason(
            feature="write_count",
            observed=write_count,
            threshold=THRESHOLD_WRITE_COUNT_HIGH,
            message=(
                f"Volume d'ecritures eleve : {int(write_count)} operations "
                f"(seuil : {THRESHOLD_WRITE_COUNT_HIGH})."
            ),
        ))

    if ext_change_ratio >= THRESHOLD_EXT_CHANGE_VERY_HIGH:
        reasons.append(AlertReason(
            feature="ext_change_ratio",
            observed=ext_change_ratio,
            threshold=THRESHOLD_EXT_CHANGE_VERY_HIGH,
            message=(
                f"Taux de renommage avec changement d'extension tres eleve : "
                f"{ext_change_ratio:.1%} (seuil : {THRESHOLD_EXT_CHANGE_VERY_HIGH:.0%}). "
                "Les ransomwares ajoutent souvent une extension propre (.locked, .enc)."
            ),
        ))
    elif ext_change_ratio >= THRESHOLD_EXT_CHANGE_HIGH:
        reasons.append(AlertReason(
            feature="ext_change_ratio",
            observed=ext_change_ratio,
            threshold=THRESHOLD_EXT_CHANGE_HIGH,
            message=(
                f"Taux de renommage avec changement d'extension eleve : "
                f"{ext_change_ratio:.1%} (seuil : {THRESHOLD_EXT_CHANGE_HIGH:.0%})."
            ),
        ))

    if files_modified >= THRESHOLD_FILES_MODIFIED:
        reasons.append(AlertReason(
            feature="files_modified",
            observed=files_modified,
            threshold=THRESHOLD_FILES_MODIFIED,
            message=(
                f"{int(files_modified)} fichiers distincts modifies dans la fenetre "
                f"(seuil : {THRESHOLD_FILES_MODIFIED}). "
                "Un acces massif sur des fichiers differents est inhabituel."
            ),
        ))

    if unique_extensions >= THRESHOLD_UNIQUE_EXT:
        reasons.append(AlertReason(
            feature="unique_extensions",
            observed=unique_extensions,
            threshold=THRESHOLD_UNIQUE_EXT,
            message=(
                f"{int(unique_extensions)} extensions differentes traitees "
                f"(seuil : {THRESHOLD_UNIQUE_EXT}). "
                "Le balayage multi-types de fichiers est un indicateur d'activite non ciblee."
            ),
        ))

    if write_rate >= THRESHOLD_WRITE_RATE_HIGH:
        reasons.append(AlertReason(
            feature="write_rate",
            observed=write_rate,
            threshold=THRESHOLD_WRITE_RATE_HIGH,
            message=(
                f"Cadence d'ecriture elevee : {write_rate:.1f} operations/s "
                f"(seuil : {THRESHOLD_WRITE_RATE_HIGH:.0f}/s). "
                "Une vitesse d'ecriture anormalement haute peut indiquer un chiffrement automatise."
            ),
        ))

    if files_modified_delta >= THRESHOLD_DELTA_HIGH:
        reasons.append(AlertReason(
            feature="files_modified_delta",
            observed=files_modified_delta,
            threshold=THRESHOLD_DELTA_HIGH,
            message=(
                f"Augmentation soudaine de {int(files_modified_delta)} fichiers "
                f"par rapport a la fenetre precedente (seuil : {THRESHOLD_DELTA_HIGH}). "
                "Une progression rapide suggere une campagne d'acces au systeme de fichiers."
            ),
        ))

    return reasons


def _combine_scores(
    if_score: Optional[float],
    rf_score: Optional[float],
) -> tuple:
    """Combine les scores IF et RF en un score unique normalise [0, 1]."""
    if if_score is not None and rf_score is not None:
        combined = 0.4 * float(if_score) + 0.6 * float(rf_score)
        return float(np.clip(combined, 0.0, 1.0)), "combined"
    if if_score is not None:
        return float(np.clip(if_score, 0.0, 1.0)), "isolation_forest"
    if rf_score is not None:
        return float(np.clip(rf_score, 0.0, 1.0)), "random_forest"
    return 0.0, "none"


def _assign_severity(model_score: float, nb_rules_triggered: int) -> str:
    """Attribue la severite finale selon le score ML et le nombre de regles."""
    high_score = model_score >= SCORE_THRESHOLD_ANOMALY
    mid_score = model_score >= SCORE_THRESHOLD_INVESTIGATE

    if high_score or (mid_score and nb_rules_triggered >= 2):
        return "anormal"
    if mid_score or nb_rules_triggered >= 1:
        return "a investiguer"
    return "normal"


def _build_recommendation(severity: str, reasons: List[AlertReason]) -> str:
    """Genere une recommandation textuelle adaptee a la severite."""
    triggered = [r.feature for r in reasons]

    if severity == "anormal":
        base = (
            "Activite significativement anormale detectee. "
            "Isolez le processus et examinez les fichiers affectes avant toute conclusion. "
        )
        if "ext_change_ratio" in triggered:
            base += "Verifiez en priorite les fichiers renommes avec une nouvelle extension. "
        if "write_count" in triggered or "write_rate" in triggered:
            base += "Etudiez les journaux I/O complets du processus. "
        return base.strip()

    if severity == "a investiguer":
        return (
            "Activite inhabituelle necessitant une investigation complementaire. "
            "Comparez avec le comportement de reference du processus. "
            "Ne prenez aucune action automatique avant confirmation humaine."
        )

    return (
        "Activite dans les limites normales. "
        "Aucune action requise a ce stade."
    )


# ---------------------------------------------------------------------------
# Fonction principale publique
# ---------------------------------------------------------------------------


def build_alerts(
    windows: pd.DataFrame,
    if_scores: Optional[np.ndarray] = None,
    rf_scores: Optional[np.ndarray] = None,
    include_normal: bool = False,
) -> List[Alert]:
    """
    Construit la liste d'alertes a partir des fenetres agregees et des scores ML.

    Parametres
    ----------
    windows : pd.DataFrame
        DataFrame de fenetres produit par feature_engineering.build_windows().
    if_scores : np.ndarray | None
        Scores normalises de l'Isolation Forest (plus grand = plus anormal).
    rf_scores : np.ndarray | None
        Scores normalises du Random Forest.
    include_normal : bool
        Si False (defaut), les alertes normales sont exclues.

    Retourne
    --------
    List[Alert] triee par score decroissant.
    """
    if windows.empty:
        logger.warning("build_alerts : DataFrame vide — aucune alerte produite.")
        return []

    n = len(windows)

    if if_scores is not None and len(if_scores) != n:
        raise ValueError(f"if_scores a {len(if_scores)} entrees mais windows en a {n}.")
    if rf_scores is not None and len(rf_scores) != n:
        raise ValueError(f"rf_scores a {len(rf_scores)} entrees mais windows en a {n}.")

    alerts: List[Alert] = []

    for idx, (_, row) in enumerate(windows.iterrows()):
        if_score_val = float(if_scores[idx]) if if_scores is not None else None
        rf_score_val = float(rf_scores[idx]) if rf_scores is not None else None
        model_score, score_source = _combine_scores(if_score_val, rf_score_val)

        reasons = _check_rules(row)
        severity = _assign_severity(model_score, len(reasons))

        if not include_normal and severity == "normal":
            continue

        feature_cols = [
            "write_count", "ext_change_ratio", "files_modified",
            "unique_extensions", "write_rate", "files_modified_delta",
            "extension_change_count",
        ]
        evidence = {
            col: round(float(row[col]), 4)
            for col in feature_cols
            if col in row.index and pd.notna(row.get(col))
        }

        window_start = str(row.get("window_start", ""))
        window_end = str(row.get("window_end", ""))
        timestamp = window_start or datetime.now(timezone.utc).isoformat()

        alert = Alert(
            alert_id=str(uuid.uuid4()),
            timestamp=timestamp,
            session_id=str(row.get("session_id", "unknown")),
            process_id=int(row.get("process_id", -1)),
            process_name=str(row.get("process_name", "inconnu")),
            window_start=window_start,
            window_end=window_end,
            severity=severity,
            model_score=model_score,
            score_source=score_source,
            reasons=reasons,
            evidence=evidence,
            recommendation=_build_recommendation(severity, reasons),
            label_true=int(row["label"]) if "label" in row.index and pd.notna(row.get("label")) else None,
        )
        alerts.append(alert)

    alerts.sort(key=lambda a: a.model_score, reverse=True)
    logger.info("build_alerts : %d alerte(s) sur %d fenetres.", len(alerts), n)
    return alerts


# ---------------------------------------------------------------------------
# Helpers de conversion
# ---------------------------------------------------------------------------


def alerts_to_dataframe(alerts: List[Alert]) -> pd.DataFrame:
    """Convertit une liste d'alertes en DataFrame aplati."""
    if not alerts:
        return pd.DataFrame(columns=[
            "alert_id", "timestamp", "session_id", "process_id",
            "process_name", "severity", "model_score", "score_source",
            "nb_reasons", "reasons_text", "recommendation", "label_true",
        ])
    return pd.DataFrame([a.to_flat_dict() for a in alerts])


def filter_alerts(
    alerts: List[Alert],
    severity: Optional[str] = None,
    min_score: float = 0.0,
    session_id: Optional[str] = None,
) -> List[Alert]:
    """Filtre la liste d'alertes selon plusieurs criteres."""
    result = alerts
    if severity is not None:
        result = [a for a in result if a.severity == severity]
    if min_score > 0.0:
        result = [a for a in result if a.model_score >= min_score]
    if session_id is not None:
        result = [a for a in result if a.session_id == session_id]
    return result


def summarize_alerts(alerts: List[Alert]) -> dict:
    """Calcule un resume statistique de la liste d'alertes."""
    if not alerts:
        return {
            "total": 0, "normal": 0, "investigate": 0, "anomaly": 0,
            "avg_score": 0.0, "max_score": 0.0, "top_features": [],
        }

    severity_counts = {"normal": 0, "a investiguer": 0, "anormal": 0}
    for a in alerts:
        severity_counts[a.severity] = severity_counts.get(a.severity, 0) + 1

    scores = [a.model_score for a in alerts]

    feature_counts: dict = {}
    for a in alerts:
        for r in a.reasons:
            feature_counts[r.feature] = feature_counts.get(r.feature, 0) + 1
    top_features = sorted(feature_counts, key=lambda k: feature_counts[k], reverse=True)[:5]

    return {
        "total": len(alerts),
        "normal": severity_counts.get("normal", 0),
        "investigate": severity_counts.get("a investiguer", 0),
        "anomaly": severity_counts.get("anormal", 0),
        "avg_score": float(np.mean(scores)),
        "max_score": float(np.max(scores)),
        "top_features": top_features,
    }
