"""
src/live_monitor.py
-------------------
Moteur de surveillance en direct indépendant de Streamlit et hautement testable.

Fonctionnalités :
- Ingestion continue de flux d'événements sans fuite d'informations.
- Fenêtrage glissant par processus et calcul des 7 caractéristiques autorisées.
- Machine à états par processus :
    ⚪ En attente (pending) -> ✅ Normale (normal) -> 🟡 Anormale (anomaly) -> 🔴 À investiguer (investigate)
- Gestion de l'hystérésis pour le retour au calme.
- Prise en compte explicite de la liste blanche documentée.
- Synthèse textuelle et tableau comparatif 'Actuel vs habituel' basés STRICTEMENT
  sur les features réelles calculées.
- Journalisation horodatée de toutes les transitions d'états.
"""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import numpy as np
import pandas as pd

try:
    from src.alert_engine import (
        THRESHOLD_WRITE_COUNT_HIGH,
        THRESHOLD_EXT_CHANGE_HIGH,
        THRESHOLD_FILES_MODIFIED,
        THRESHOLD_UNIQUE_EXT,
        THRESHOLD_WRITE_RATE_HIGH,
        THRESHOLD_DELTA_HIGH,
        SCORE_THRESHOLD_INVESTIGATE,
        SCORE_THRESHOLD_ANOMALY,
    )
    from src.feature_engineering import AUTHORIZED_FEATURES, safe_divide
except ImportError:
    from alert_engine import (
        THRESHOLD_WRITE_COUNT_HIGH,
        THRESHOLD_EXT_CHANGE_HIGH,
        THRESHOLD_FILES_MODIFIED,
        THRESHOLD_UNIQUE_EXT,
        THRESHOLD_WRITE_RATE_HIGH,
        THRESHOLD_DELTA_HIGH,
        SCORE_THRESHOLD_INVESTIGATE,
        SCORE_THRESHOLD_ANOMALY,
    )
    from feature_engineering import AUTHORIZED_FEATURES, safe_divide

logger = logging.getLogger(__name__)

# Processus connus légitimes ou d'infrastructure (liste blanche documentée)
DEFAULT_WHITELIST: Set[str] = {
    "svchost.exe",
    "explorer.exe",
    "onedrive.exe",
    "dropbox.exe",
    "searchindexer.exe",
    "system",
}


@dataclass
class AppState:
    """État complet et historique d'une application sous surveillance."""
    app_key: str
    process_name: str
    process_id: int
    state: str = "pending"  # pending, normal, anomaly, investigate
    score: float = 0.0      # Score de 0 à 100
    is_whitelisted: bool = False
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    last_event_text: str = ""
    # Historique glissant des métriques observées
    current_metrics: Dict[str, float] = field(default_factory=lambda: {
        "files_modified": 0.0,
        "write_count": 0.0,
        "extension_change_count": 0.0,
        "unique_extensions": 0.0,
        "write_rate": 0.0,
        "ext_change_ratio": 0.0,
        "files_modified_delta": 0.0,
    })
    baseline_metrics: Dict[str, float] = field(default_factory=lambda: {
        "files_modified": 1.0,
        "write_count": 2.0,
        "extension_change_count": 0.0,
        "unique_extensions": 1.0,
        "write_rate": 0.2,
        "ext_change_ratio": 0.0,
        "files_modified_delta": 0.0,
    })
    consecutive_anomalous_windows: int = 0
    consecutive_quiet_windows: int = 0
    anomaly_start: Optional[datetime] = None
    anomaly_duration_seconds: float = 0.0
    peak_score: float = 0.0
    reasons: List[str] = field(default_factory=list)
    recent_evidence_events: List[Dict[str, Any]] = field(default_factory=list)
    score_history: List[Tuple[float, float]] = field(default_factory=list)  # (rel_time_s, score)


class LiveMonitor:
    """Moteur central d'analyse de comportement et machine à états en direct."""

    def __init__(
        self,
        window_seconds: int = 10,
        threshold_score: float = 0.60,
        consecutive_windows_to_investigate: int = 2,
        quiet_windows_hysteresis: int = 3,
        whitelist: Optional[Set[str]] = None,
        model: Any = None,
        model_type: str = "rules_or_if",
    ) -> None:
        self.window_seconds = max(5, int(window_seconds))
        self.threshold_score = float(threshold_score)
        self.consecutive_windows_to_investigate = int(consecutive_windows_to_investigate)
        self.quiet_windows_hysteresis = int(quiet_windows_hysteresis)
        self.whitelist = {p.lower() for p in (whitelist or DEFAULT_WHITELIST)}
        self.model = model
        self.model_type = model_type

        # Clé = f"{process_name}:{process_id}"
        self.apps: Dict[str, AppState] = {}
        # Événements récents par application pour le fenêtrage
        self._app_event_buffers: Dict[str, Deque[Dict[str, Any]]] = defaultdict(deque)
        # Dernier nombre de fichiers pour le delta
        self._prev_files_modified: Dict[str, int] = defaultdict(int)
        # Journal des transitions
        self.transition_log: List[Dict[str, Any]] = []
        self.total_events_processed: int = 0
        self.simulation_start_time: Optional[datetime] = None
        self.latest_simulated_time: Optional[datetime] = None

    def reset(self) -> None:
        """Réinitialise totalement le moniteur."""
        self.apps.clear()
        self._app_event_buffers.clear()
        self._prev_files_modified.clear()
        self.transition_log.clear()
        self.total_events_processed = 0
        self.simulation_start_time = None
        self.latest_simulated_time = None

    def ingest_events(self, events_batch: pd.DataFrame) -> None:
        """Ingère et traite un nouveau lot d'événements élémentaires."""
        if events_batch is None or events_batch.empty:
            return

        df = events_batch.copy()
        if "timestamp" in df.columns and not pd.api.types.is_datetime64_any_dtype(df["timestamp"]):
            df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

        for _, row in df.iterrows():
            self._process_single_event(row)

    def _process_single_event(self, event: pd.Series) -> None:
        self.total_events_processed += 1
        p_name = str(event.get("process_name", "unknown.exe"))
        p_id = int(event.get("process_id", 0))
        app_key = f"{p_name}:{p_id}"
        ts = event.get("timestamp")
        if isinstance(ts, str):
            ts = pd.to_datetime(ts, utc=True)

        if self.simulation_start_time is None and ts is not None:
            self.simulation_start_time = ts
        self.latest_simulated_time = ts

        # Initialisation si nouvelle application
        if app_key not in self.apps:
            is_wl = p_name.lower() in self.whitelist
            self.apps[app_key] = AppState(
                app_key=app_key,
                process_name=p_name,
                process_id=p_id,
                state="pending",
                is_whitelisted=is_wl,
                first_seen=ts,
                last_seen=ts,
            )

        app = self.apps[app_key]
        app.last_seen = ts
        app.last_event_text = f"{event.get('event_type', 'op')} -> {event.get('extension_after', '-')}"

        # Conserver pour les preuves (derniers 8 événements)
        record = {
            "timestamp": str(ts),
            "event_type": str(event.get("event_type", "")),
            "write_ops": int(event.get("write_ops", 0)),
            "ext_before": str(event.get("extension_before", "")),
            "ext_after": str(event.get("extension_after", "")),
        }
        app.recent_evidence_events.append(record)
        if len(app.recent_evidence_events) > 8:
            app.recent_evidence_events.pop(0)

        # Ajouter au buffer glissant
        buffer = self._app_event_buffers[app_key]
        buffer.append({
            "timestamp": ts,
            "event_type": str(event.get("event_type", "")),
            "write_ops": int(event.get("write_ops", 0)),
            "extension_before": str(event.get("extension_before", "none")),
            "extension_after": str(event.get("extension_after", "none")),
        })

        # Purger les événements antérieurs à la fenêtre
        cutoff = ts - pd.Timedelta(seconds=self.window_seconds)
        while buffer and buffer[0]["timestamp"] < cutoff:
            buffer.popleft()

        # Évaluer la fenêtre courante pour cette application
        self._evaluate_app_window(app, buffer, ts)

    def _evaluate_app_window(
        self,
        app: AppState,
        window_events: Deque[Dict[str, Any]],
        current_time: datetime,
    ) -> None:
        if not window_events:
            return

        w_df = pd.DataFrame(list(window_events))
        # Calcul des caractéristiques autorisées
        write_count = int(w_df["write_ops"].sum())
        files_modified = int(len(w_df))
        if not w_df.empty:
            is_ext_changed = (
                (w_df["extension_before"] != w_df["extension_after"])
                & (w_df["extension_before"] != "none")
                & (w_df["extension_after"] != "none")
            )
            ext_change_count = int(is_ext_changed.sum())
        else:
            ext_change_count = 0

        unique_exts_set = set()
        for col in ["extension_before", "extension_after"]:
            if col in w_df.columns:
                unique_exts_set.update(x for x in w_df[col].dropna() if x != "none")
        unique_extensions = max(1, len(unique_exts_set))

        write_rate = float(write_count / self.window_seconds)
        ext_change_ratio = float(safe_divide(ext_change_count, files_modified, 0.0))
        delta = max(0, files_modified - self._prev_files_modified[app.app_key])
        self._prev_files_modified[app.app_key] = files_modified

        current_metrics = {
            "files_modified": float(files_modified),
            "write_count": float(write_count),
            "extension_change_count": float(ext_change_count),
            "unique_extensions": float(unique_extensions),
            "write_rate": float(write_rate),
            "ext_change_ratio": float(ext_change_ratio),
            "files_modified_delta": float(delta),
        }
        app.current_metrics = current_metrics

        # Mise à jour de la baseline (moyenne glissante exponentielle)
        for k in app.baseline_metrics:
            app.baseline_metrics[k] = round(0.9 * app.baseline_metrics[k] + 0.1 * current_metrics[k], 2)

        # Calcul du score d'anomalie
        raw_score, reasons = self._compute_anomaly_score(current_metrics, app.is_whitelisted)
        score_100 = round(np.clip(raw_score * 100.0, 0.0, 100.0), 1)
        app.score = score_100
        app.reasons = reasons

        rel_time = (current_time - self.simulation_start_time).total_seconds() if self.simulation_start_time else 0.0
        app.score_history.append((rel_time, score_100))
        if len(app.score_history) > 30:
            app.score_history.pop(0)

        # Machine à états
        self._update_state_machine(app, raw_score, reasons, current_time)

    def _compute_anomaly_score(
        self,
        metrics: Dict[str, float],
        is_whitelisted: bool,
    ) -> Tuple[float, List[str]]:
        reasons: List[str] = []
        score_components = []

        # Si un modèle ML entraîné est disponible, l'utiliser en priorité
        if self.model is not None and hasattr(self.model, "score_samples"):
            try:
                row_features = pd.DataFrame([[metrics[c] for c in AUTHORIZED_FEATURES]], columns=AUTHORIZED_FEATURES)
                raw = self.model.score_samples(row_features)[0]
                norm_score = float(np.clip(-raw, 0.0, 1.0))
                score_components.append(norm_score)
            except Exception as e:
                logger.warning(f"Erreur d'inférence modèle ML: {e}")

        # Détection basée sur les règles expertes documentées
        rule_score = 0.0
        if metrics["write_count"] >= THRESHOLD_WRITE_COUNT_HIGH:
            rule_score += 0.35
            reasons.append(f"Écritures élevées : {int(metrics['write_count'])} ops (seuil ≥ {THRESHOLD_WRITE_COUNT_HIGH})")

        if metrics["ext_change_ratio"] >= THRESHOLD_EXT_CHANGE_HIGH:
            rule_score += 0.40
            reasons.append(f"Changements d'extension massifs : {metrics['ext_change_ratio']:.1%} des opérations")

        if metrics["unique_extensions"] >= THRESHOLD_UNIQUE_EXT:
            rule_score += 0.20
            reasons.append(f"Multiplicité anormale d'extensions : {int(metrics['unique_extensions'])} extensions touchées")

        if metrics["write_rate"] >= THRESHOLD_WRITE_RATE_HIGH:
            rule_score += 0.25
            reasons.append(f"Cadence d'écriture critique : {metrics['write_rate']:.1f} ops/s")

        if metrics["files_modified_delta"] >= THRESHOLD_DELTA_HIGH:
            rule_score += 0.15
            reasons.append(f"Accélération soudaine : +{int(metrics['files_modified_delta'])} fichiers par rapport à la fenêtre précédente")

        score_components.append(min(1.0, rule_score))
        final_score = float(np.mean(score_components))

        # Modération pour la liste blanche documentée
        if is_whitelisted:
            final_score = final_score * 0.5
            if reasons:
                reasons.append("⚠️ Processus sur liste blanche d'infrastructure : sévérité modérée.")

        return min(1.0, max(0.0, final_score)), reasons

    def _update_state_machine(
        self,
        app: AppState,
        raw_score: float,
        reasons: List[str],
        current_time: datetime,
    ) -> None:
        old_state = app.state
        is_above_threshold = raw_score >= self.threshold_score

        if is_above_threshold:
            app.consecutive_anomalous_windows += 1
            app.consecutive_quiet_windows = 0
            if app.anomaly_start is None:
                app.anomaly_start = current_time
            app.anomaly_duration_seconds = (current_time - app.anomaly_start).total_seconds()
            app.peak_score = max(app.peak_score, app.score)
        else:
            app.consecutive_quiet_windows += 1
            app.consecutive_anomalous_windows = 0

        # Transitions
        new_state = old_state

        if old_state in ("pending", "normal"):
            if is_above_threshold:
                # Si plusieurs indicateurs concordants graves dans la même fenêtre -> investigate direct
                if len(reasons) >= 2 and raw_score >= (self.threshold_score + 0.15):
                    new_state = "investigate"
                else:
                    new_state = "anomaly"
            else:
                new_state = "normal"

        elif old_state == "anomaly":
            if app.consecutive_anomalous_windows >= self.consecutive_windows_to_investigate or len(reasons) >= 2:
                new_state = "investigate"
            elif app.consecutive_quiet_windows >= self.quiet_windows_hysteresis:
                new_state = "normal"
                app.anomaly_start = None

        elif old_state == "investigate":
            # Hystérésis stricte pour retour de investigate -> normal
            if app.consecutive_quiet_windows >= (self.quiet_windows_hysteresis + 1):
                new_state = "normal"
                app.anomaly_start = None

        if new_state != old_state:
            app.state = new_state
            self.transition_log.append({
                "timestamp": current_time.strftime("%H:%M:%S") if current_time else "—",
                "app": app.process_name,
                "pid": app.process_id,
                "old_state": old_state,
                "new_state": new_state,
                "score": app.score,
                "reason": reasons[0] if reasons else "Retour à un comportement nominal",
            })
            if len(self.transition_log) > 100:
                self.transition_log.pop(0)

    def generate_synthesis_phrase(self, app: AppState) -> str:
        """Produit une phrase de synthèse en français 100% basée sur les features observées."""
        if app.state == "pending":
            return f"{app.process_name} (PID {app.process_id}) est en attente d'activité dans le flux."
        if app.state == "normal":
            return f"{app.process_name} (PID {app.process_id}) présente une activité stable conforme aux profils légitimes habituels."

        ratio_files = safe_divide(app.current_metrics["files_modified"], app.baseline_metrics["files_modified"], 1.0)
        duration_s = int(app.anomaly_duration_seconds)

        if app.current_metrics["ext_change_ratio"] > 0.3:
            return (
                f"{app.process_name} modifie {app.current_metrics['ext_change_ratio']:.1%} de ses fichiers "
                f"en changeant d'extension ({int(app.current_metrics['extension_change_count'])} renommages) "
                f"depuis {duration_s}s."
            )
        elif ratio_files > 1.8:
            return (
                f"{app.process_name} modifie {ratio_files:.1f}× plus de fichiers que d'habitude "
                f"avec une cadence de {app.current_metrics['write_rate']:.1f} écritures/s depuis {duration_s}s."
            )
        else:
            return (
                f"{app.process_name} affiche un pic d'opérations d'écriture ({int(app.current_metrics['write_count'])} ops) "
                f"inhabituel pour son profil de base."
            )
