"""Module de prétraitement et de validation des journaux d'événements.

Fournit des fonctions rigoureuses pour :
- Valider l'intégrité et la conformité des schémas de logs d'événements.
- Générer un rapport d'audit d'erreurs lisible et détaillé.
- Effectuer un partitionnement (Train / Validation / Test) STRICTEMENT par scénario.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd


# Spécification des contraintes du schéma events.csv
REQUIRED_COLUMNS: List[str] = [
    "event_id",
    "timestamp",
    "scenario_id",
    "session_id",
    "process_name",
    "process_id",
    "event_type",
    "extension_before",
    "extension_after",
    "write_ops",
    "label",
    "activity_type",
]

ALLOWED_EVENT_TYPES: set[str] = {
    "file_create",
    "file_write",
    "file_rename",
    "file_delete",
}

ALLOWED_ACTIVITY_TYPES: set[str] = {
    "normal",
    "batch_legit",
    "ambiguous",
    "ransomware_like",
}


def validate_events(df: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Valide la conformité d'un DataFrame d'événements par rapport au schéma strict.

    Contrôles appliqués :
    1. Présence de l'intégralité des 12 colonnes obligatoires.
    2. Cohérence des types de données (numériques, chaînes, booléens/catégories).
    3. Validité des horodatages UTC.
    4. Unicité stricte des identifiants (absence de doublons sur 'event_id').
    5. Absence de valeurs numériques négatives ('write_ops' >= 0, 'process_id' > 0).
    6. Appartenance de 'event_type' à la nomenclature autorisée.
    7. Appartenance de 'activity_type' aux 4 profils autorisés.
    8. Validité binaire de 'label' (doit valoir 0 ou 1).

    Args:
        df: DataFrame d'événements bruts à vérifier.

    Returns:
        Tuple[pd.DataFrame, dict]:
            - df_valide : DataFrame ne contenant que les enregistrements 100% conformes.
            - rapport_erreurs : Dictionnaire synthétique et lisible détaillant les anomalies trouvées.
    """
    rapport: Dict[str, Any] = {
        "is_valid": True,
        "initial_rows_count": len(df),
        "valid_rows_count": 0,
        "rejected_rows_count": 0,
        "missing_columns": [],
        "errors": {},
    }

    if df.empty:
        rapport["is_valid"] = False
        rapport["errors"]["empty_dataset"] = "Le DataFrame est vide."
        return pd.DataFrame(columns=REQUIRED_COLUMNS), rapport

    # 1. Vérification des colonnes obligatoires
    missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        rapport["is_valid"] = False
        rapport["missing_columns"] = missing_cols
        rapport["errors"]["missing_columns"] = (
            f"Colonnes obligatoires manquantes : {missing_cols}"
        )
        # Impossible de poursuivre les validations de contenu sans les colonnes nécessaires
        return pd.DataFrame(), rapport

    # Copie de travail pour ne pas altérer le DataFrame d'origine
    working_df = df.copy()

    # Masque booléen des lignes valides (initialisé à True pour toutes les lignes)
    valid_mask = pd.Series(True, index=working_df.index)

    # 2. Validation des horodatages (conversion en datetime UTC si nécessaire)
    if not pd.api.types.is_datetime64_any_dtype(working_df["timestamp"]):
        parsed_dates = pd.to_datetime(working_df["timestamp"], utc=True, errors="coerce")
        invalid_dates_mask = parsed_dates.isna()
        if invalid_dates_mask.any():
            invalid_count = int(invalid_dates_mask.sum())
            valid_mask &= ~invalid_dates_mask
            rapport["errors"]["invalid_timestamps"] = (
                f"{invalid_count} ligne(s) avec un horodatage non convertible en datetime UTC."
            )
        working_df["timestamp"] = parsed_dates

    # 3. Validation de l'unicité des 'event_id'
    duplicates_mask = working_df.duplicated(subset=["event_id"], keep=False)
    if duplicates_mask.any():
        dup_count = int(duplicates_mask.sum())
        valid_mask &= ~duplicates_mask
        rapport["errors"]["duplicate_event_ids"] = (
            f"{dup_count} ligne(s) impliquées dans des doublons de 'event_id'."
        )

    # 4. Validation des valeurs numériques négatives
    # 'write_ops' doit être >= 0
    numeric_write_ops = pd.to_numeric(working_df["write_ops"], errors="coerce")
    invalid_write_ops_mask = numeric_write_ops.isna() | (numeric_write_ops < 0)
    if invalid_write_ops_mask.any():
        bad_count = int(invalid_write_ops_mask.sum())
        valid_mask &= ~invalid_write_ops_mask
        rapport["errors"]["invalid_write_ops"] = (
            f"{bad_count} ligne(s) avec 'write_ops' négatif ou non numérique."
        )

    # 'process_id' doit être un entier > 0
    numeric_pid = pd.to_numeric(working_df["process_id"], errors="coerce")
    invalid_pid_mask = numeric_pid.isna() | (numeric_pid <= 0)
    if invalid_pid_mask.any():
        bad_count = int(invalid_pid_mask.sum())
        valid_mask &= ~invalid_pid_mask
        rapport["errors"]["invalid_process_id"] = (
            f"{bad_count} ligne(s) avec 'process_id' non strictement positif ou non entier."
        )

    # 5. Validation de 'event_type'
    invalid_event_types_mask = ~working_df["event_type"].astype(str).isin(ALLOWED_EVENT_TYPES)
    if invalid_event_types_mask.any():
        bad_count = int(invalid_event_types_mask.sum())
        bad_values = list(working_df.loc[invalid_event_types_mask, "event_type"].unique())
        valid_mask &= ~invalid_event_types_mask
        rapport["errors"]["invalid_event_types"] = (
            f"{bad_count} ligne(s) avec 'event_type' non autorisé : {bad_values} "
            f"(valeurs permises : {list(ALLOWED_EVENT_TYPES)})"
        )

    # 6. Validation de 'activity_type'
    invalid_act_types_mask = ~working_df["activity_type"].astype(str).isin(ALLOWED_ACTIVITY_TYPES)
    if invalid_act_types_mask.any():
        bad_count = int(invalid_act_types_mask.sum())
        bad_values = list(working_df.loc[invalid_act_types_mask, "activity_type"].unique())
        valid_mask &= ~invalid_act_types_mask
        rapport["errors"]["invalid_activity_types"] = (
            f"{bad_count} ligne(s) avec 'activity_type' non autorisé : {bad_values} "
            f"(valeurs permises : {list(ALLOWED_ACTIVITY_TYPES)})"
        )

    # 7. Validation de 'label'
    numeric_labels = pd.to_numeric(working_df["label"], errors="coerce")
    invalid_label_mask = numeric_labels.isna() | (~numeric_labels.isin([0, 1]))
    if invalid_label_mask.any():
        bad_count = int(invalid_label_mask.sum())
        valid_mask &= ~invalid_label_mask
        rapport["errors"]["invalid_labels"] = (
            f"{bad_count} ligne(s) avec 'label' non binaire (doit valoir 0 ou 1)."
        )

    # Construction du DataFrame nettoyé
    df_valide = working_df.loc[valid_mask].copy()

    # Cast propre des types sur les données valides
    df_valide["process_id"] = df_valide["process_id"].astype(int)
    df_valide["write_ops"] = df_valide["write_ops"].astype(int)
    df_valide["label"] = df_valide["label"].astype(int)

    rapport["valid_rows_count"] = len(df_valide)
    rapport["rejected_rows_count"] = len(working_df) - len(df_valide)
    rapport["is_valid"] = (rapport["rejected_rows_count"] == 0) and (len(missing_cols) == 0)

    return df_valide, rapport


def validate_and_clean(df: pd.DataFrame) -> pd.DataFrame:
    """Valide et retourne le DataFrame d'événements nettoyé."""
    clean_df, _ = validate_events(df)
    return clean_df


from src.anomaly_detection import split_by_scenario
