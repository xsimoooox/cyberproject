"""Module de chargement sécurisé des journaux d'événements.

Supporte les formats CSV et JSON, avec conversion automatique des horodatages
en fuseau horaire UTC et validation de l'accessibilité du fichier.
"""

from __future__ import annotations

from pathlib import Path
from typing import Union

import pandas as pd


def load_events(path: Union[str, Path]) -> pd.DataFrame:
    """Charge un fichier d'événements au format CSV ou JSON.

    Args:
        path: Chemin vers le fichier de logs à charger.

    Returns:
        pd.DataFrame: DataFrame contenant les événements avec 'timestamp' converti en datetime UTC.

    Raises:
        FileNotFoundError: Si le fichier spécifié n'existe pas.
        ValueError: Si le format de fichier n'est ni CSV ni JSON.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Le fichier spécifié n'existe pas : {file_path}")

    suffix = file_path.suffix.lower()

    if suffix == ".csv":
        df = pd.read_csv(file_path, dtype={"process_id": int, "write_ops": int, "label": int})
    elif suffix in (".json", ".jsonl"):
        df = pd.read_json(file_path)
    else:
        raise ValueError(
            f"Format de fichier non pris en charge : '{suffix}'. "
            f"Formats acceptés : .csv, .json, .jsonl"
        )

    # Conversion de la colonne timestamp en datetime UTC si présente
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

    return df
