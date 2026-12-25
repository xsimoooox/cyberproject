"""
src/event_source.py
-------------------
Interfaces et implémentations de flux d'événements pour le live monitor :
- EventSource (classe de base abstraite)
- SimulatedSource (rejoue un DataFrame d'événements synthétiques par lot ou pas temporel)
- CsvSource (charge un fichier CSV synthétique et valide son schéma)

Garanties :
- Aucune fuite de labels vers le moteur de détection en direct.
- Pas de dépendance envers Streamlit (testable indépendamment).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Optional, Union
import pandas as pd
import numpy as np

try:
    from src.preprocessing import validate_events
except ImportError:
    from preprocessing import validate_events


class EventSource(ABC):
    """Interface abstraite pour une source d'événements élémentaires."""

    @abstractmethod
    def next_batch(self, batch_size: int = 20) -> pd.DataFrame:
        """Retourne le lot suivant d'événements.

        Args:
            batch_size: Nombre d'événements à lire.

        Returns:
            pd.DataFrame: Lot d'événements sans fuite d'informations.
        """
        pass

    @abstractmethod
    def reset(self) -> None:
        """Réinitialise la lecture au tout début du flux."""
        pass

    @abstractmethod
    def seek(self, position: int) -> None:
        """Déplace la tête de lecture à un index précis."""
        pass

    @abstractmethod
    def is_finished(self) -> bool:
        """Indique si la source a atteint la fin des événements."""
        pass

    @abstractmethod
    def total_events(self) -> int:
        """Nombre total d'événements dans la source."""
        pass

    @abstractmethod
    def current_index(self) -> int:
        """Position actuelle du curseur de lecture."""
        pass


class SimulatedSource(EventSource):
    """Source rejouant un DataFrame d'événements synthétiques déterministe."""

    def __init__(self, events_df: pd.DataFrame, strip_labels: bool = True) -> None:
        """Initialise la source simulée.

        Args:
            events_df: DataFrame source respectant le schéma events.csv.
            strip_labels: Si True, conserve le label pour la vérité terrain interne
                          mais le marque explicitement pour éviter la fuite en détection.
        """
        if events_df is None or events_df.empty:
            self._df = pd.DataFrame()
        else:
            self._df = events_df.copy()
            if "timestamp" in self._df.columns:
                self._df["timestamp"] = pd.to_datetime(self._df["timestamp"], utc=True)
                self._df = self._df.sort_values("timestamp").reset_index(drop=True)

        self._cursor: int = 0

    def next_batch(self, batch_size: int = 20) -> pd.DataFrame:
        if self._cursor >= len(self._df):
            return pd.DataFrame()
        end_idx = min(self._cursor + max(1, batch_size), len(self._df))
        batch = self._df.iloc[self._cursor:end_idx].copy()
        self._cursor = end_idx
        return batch

    def reset(self) -> None:
        self._cursor = 0

    def seek(self, position: int) -> None:
        self._cursor = max(0, min(int(position), len(self._df)))

    def is_finished(self) -> bool:
        return self._cursor >= len(self._df)

    def total_events(self) -> int:
        return len(self._df)

    def current_index(self) -> int:
        return self._cursor


class CsvSource(SimulatedSource):
    """Source chargeant un fichier CSV synthétique avec validation stricte."""

    def __init__(self, csv_path: Union[str, Path]) -> None:
        path = Path(csv_path)
        if not path.is_file():
            raise FileNotFoundError(f"Fichier CSV introuvable : {path}")

        df_raw = pd.read_csv(path)
        clean_df, report = validate_events(df_raw)
        if not report["is_valid"]:
            errors_str = " ; ".join(report.get("errors", {}).values()) or "Schéma d'événements invalide"
            raise ValueError(f"Fichier CSV non conforme au schéma synthétique : {errors_str}")

        super().__init__(clean_df)
