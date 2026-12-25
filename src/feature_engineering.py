"""Module d'ingénierie des caractéristiques temporelles (Feature Engineering).

Ce module transforme les journaux d'événements élémentaires (events.csv) en une
représentation agrégée par fenêtre temporelle (windows.csv) et isole strictement
les caractéristiques autorisées pour l'apprentissage automatique.
"""

from __future__ import annotations

from typing import List, Optional, Set

import numpy as np
import pandas as pd


# 7 Caractéristiques autorisées pour l'apprentissage automatique
AUTHORIZED_FEATURES: List[str] = [
    "files_modified",
    "write_count",
    "extension_change_count",
    "unique_extensions",
    "write_rate",
    "ext_change_ratio",
    "files_modified_delta",
]

# Colonnes strictement interdites comme variables prédictives (features)
FORBIDDEN_COLUMNS: Set[str] = {
    "label",
    "activity_type",
    "scenario_id",
    "session_id",
    "process_name",
    "process_id",
    "window_start",
    "window_seconds",
    "event_id",
}


def safe_divide(numerator: float, denominator: float, default: float = 0.0) -> float:
    """Division sécurisée pour éviter les erreurs de division par zéro.

    Args:
        numerator: Numérateur.
        denominator: Dénominateur.
        default: Valeur retournée si le dénominateur est nul ou non fini (défaut : 0.0).

    Returns:
        float: Résultat de la division ou valeur par défaut.
    """
    if denominator == 0 or np.isnan(denominator) or np.isinf(denominator):
        return default
    return float(numerator / denominator)


def count_unique_extensions(sub_df: pd.DataFrame) -> int:
    """Calcule le nombre d'extensions distinctes réelles dans un sous-ensemble d'événements.

    Exclut la sentinelle 'none' (utilisée lors des créations ou suppressions).

    Args:
        sub_df: Sous-DataFrame contenant 'extension_before' et 'extension_after'.

    Returns:
        int: Nombre d'extensions distinctes valides.
    """
    exts = set()
    if "extension_before" in sub_df.columns:
        exts.update(sub_df["extension_before"].dropna().unique())
    if "extension_after" in sub_df.columns:
        exts.update(sub_df["extension_after"].dropna().unique())

    # Exclure la chaîne 'none'
    exts.discard("none")
    return len(exts)


def count_extension_changes(sub_df: pd.DataFrame) -> int:
    """Compte le nombre d'opérations de renommage effectives avec modification d'extension.

    Un changement d'extension suspect correspond à un renommage où l'extension avant
    est différente de l'extension après, en ignorant les créations ('none' -> ext)
    et les suppressions (ext -> 'none').

    Args:
        sub_df: Sous-DataFrame de la fenêtre.

    Returns:
        int: Nombre d'événements de renommage avec altération d'extension.
    """
    if sub_df.empty:
        return 0

    is_rename = sub_df["event_type"] == "file_rename"
    ext_changed = sub_df["extension_before"] != sub_df["extension_after"]
    not_none = (sub_df["extension_before"] != "none") & (sub_df["extension_after"] != "none")

    return int((is_rename & ext_changed & not_none).sum())


def build_windows(df: pd.DataFrame, window_seconds: int = 10) -> pd.DataFrame:
    """Agrège les événements élémentaires en fenêtres temporelles par (session_id, process_id).

    Pour chaque tranche de `window_seconds`, calcule les métriques comportementales :
    - files_modified : nombre de fichiers distincts touchés
    - write_count : somme cumulée des écritures (write_ops)
    - extension_change_count : nombre de renommages avec modification d'extension
    - unique_extensions : nombre d'extensions cibles distinctes
    - write_rate : write_count / window_seconds
    - ext_change_ratio : extension_change_count / files_modified (division sûre)
    - files_modified_delta : variation de files_modified vs la fenêtre précédente du même processus (0 pour la 1ère)
    - label : 1 si au moins un événement de la fenêtre a label=1, sinon 0
    - activity_type : profil d'activité du scénario

    Args:
        df: DataFrame d'événements validé issu de events.csv.
        window_seconds: Largeur de la fenêtre en secondes (défaut : 10).

    Returns:
        pd.DataFrame: Table agrégée conforme au schéma windows.csv.
    """
    output_columns = [
        "scenario_id",
        "session_id",
        "process_id",
        "process_name",
        "window_start",
        "window_seconds",
        "files_modified",
        "write_count",
        "extension_change_count",
        "unique_extensions",
        "write_rate",
        "ext_change_ratio",
        "files_modified_delta",
        "label",
        "activity_type",
    ]

    if df.empty:
        return pd.DataFrame(columns=output_columns)

    if window_seconds <= 0:
        raise ValueError(f"window_seconds doit être strictement positif, reçu : {window_seconds}")

    working_df = df.copy()
    if not pd.api.types.is_datetime64_any_dtype(working_df["timestamp"]):
        working_df["timestamp"] = pd.to_datetime(working_df["timestamp"], utc=True)

    # Identifier la colonne représentant le fichier si disponible
    file_col = None
    for candidate in ["target_file", "file_name", "file_path", "file_id"]:
        if candidate in working_df.columns:
            file_col = candidate
            break

    # Tri chronologique par session et processus
    sort_cols = ["session_id", "process_id", "timestamp"]
    working_df = working_df.sort_values(by=sort_cols).reset_index(drop=True)

    windows_records = []

    # Regroupement par session et par processus
    grouped = working_df.groupby(["session_id", "process_id"], sort=False)

    for (session_id, process_id), group in grouped:
        scenario_id = group["scenario_id"].iloc[0]
        process_name = group["process_name"].iloc[0]
        activity_type = group["activity_type"].iloc[0]

        # Détermination du début temporel de la session
        session_start = group["timestamp"].min()

        # Calcul de l'index de fenêtre pour chaque événement (tumbling windows)
        offsets = (group["timestamp"] - session_start).dt.total_seconds()
        window_indices = np.floor(offsets / window_seconds).astype(int)

        group = group.assign(_window_idx=window_indices)

        prev_files_modified = None

        for w_idx, w_events in group.groupby("_window_idx", sort=True):
            w_start = session_start + pd.Timedelta(seconds=w_idx * window_seconds)
            w_start_str = w_start.strftime("%Y-%m-%dT%H:%M:%SZ")

            # 1. files_modified : fichiers distincts ou nombre d'opérations sur fichiers
            if file_col is not None:
                files_mod = int(w_events[file_col].nunique())
            else:
                # Si aucune colonne de nom de fichier n'existe, on compte les opérations fichiers
                files_mod = len(w_events)

            # 2. write_count : somme de write_ops
            write_cnt = int(w_events["write_ops"].sum())

            # 3. extension_change_count : renommages avec modification effective
            ext_change_cnt = count_extension_changes(w_events)

            # 4. unique_extensions : extensions distinctes
            unique_exts = count_unique_extensions(w_events)

            # 5. write_rate : write_count / window_seconds
            w_rate = safe_divide(write_cnt, window_seconds, default=0.0)

            # 6. ext_change_ratio : extension_change_count / files_modified
            ext_ratio = safe_divide(ext_change_cnt, files_mod, default=0.0)

            # 7. files_modified_delta : écart vs fenêtre précédente du même processus
            if prev_files_modified is None:
                delta_files = 0
            else:
                delta_files = int(files_mod - prev_files_modified)
            prev_files_modified = files_mod

            # 8. label : 1 si au moins un événement a label=1
            w_label = 1 if (w_events["label"] == 1).any() else 0

            record = {
                "scenario_id": scenario_id,
                "session_id": session_id,
                "process_id": process_id,
                "process_name": process_name,
                "window_start": w_start_str,
                "window_seconds": int(window_seconds),
                "files_modified": files_mod,
                "write_count": write_cnt,
                "extension_change_count": ext_change_cnt,
                "unique_extensions": unique_exts,
                "write_rate": round(w_rate, 4),
                "ext_change_ratio": round(ext_ratio, 4),
                "files_modified_delta": delta_files,
                "label": w_label,
                "activity_type": activity_type,
            }
            windows_records.append(record)

    windows_df = pd.DataFrame(windows_records)
    if windows_df.empty:
        return pd.DataFrame(columns=output_columns)

    return windows_df[output_columns]


def get_feature_matrix(
    windows: pd.DataFrame,
    requested_features: Optional[List[str]] = None,
) -> pd.DataFrame:
    """Extrait la matrice de caractéristiques (X) destinée aux modèles d'apprentissage.

    RÈGLE DE RIGUEUR STRICTE :
    - N'autorise que les 7 caractéristiques définies dans AUTHORIZED_FEATURES.
    - Lève une exception immédiate si une colonne interdite (label, activity_type,
      process_name, etc.) est sollicitée ou incluse, évitant toute fuite d'information.

    Args:
        windows: DataFrame agrégé issu de build_windows.
        requested_features: Liste optionnelle de sous-features. Par défaut, toutes les 7.

    Returns:
        pd.DataFrame: Matrice X numérique prête pour l'inférence ou l'entraînement.

    Raises:
        ValueError: Si une feature interdite est demandée ou si les colonnes requises sont absentes.
    """
    target_features = requested_features or AUTHORIZED_FEATURES

    # Vérification d'interdiction stricte
    for feat in target_features:
        if feat in FORBIDDEN_COLUMNS:
            raise ValueError(
                f"Violation de sécurité ML : la colonne '{feat}' est strictement interdite "
                f"comme variable prédictive (feature leakage)."
            )
        if feat not in AUTHORIZED_FEATURES:
            raise ValueError(
                f"Feature non autorisée : '{feat}'. Les seules variables admises sont : {AUTHORIZED_FEATURES}"
            )

    # Vérification de présence dans le DataFrame fourni
    missing = [f for f in target_features if f not in windows.columns]
    if missing:
        raise KeyError(
            f"Les colonnes suivantes sont absentes du DataFrame de fenêtres : {missing}"
        )

    # Extraction et conversion stricte en type float pour le ML
    feature_matrix = windows[target_features].copy()
    for col in target_features:
        feature_matrix[col] = pd.to_numeric(feature_matrix[col], errors="coerce").fillna(0.0)

    return feature_matrix


def main() -> None:
    """Point d'entrée CLI pour construire windows.csv à partir de events.csv."""
    import argparse
    from pathlib import Path
    from src.data_loader import load_events

    parser = argparse.ArgumentParser(
        description="Constructeur de fenêtres temporelles (Feature Engineering RBD)."
    )
    parser.add_argument(
        "--input",
        type=str,
        default="data/events.csv",
        help="Chemin vers le fichier events.csv.",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="data/windows.csv",
        help="Chemin de sortie pour windows.csv.",
    )
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=10,
        help="Durée de la fenêtre en secondes (défaut : 10).",
    )

    args = parser.parse_args()
    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        raise FileNotFoundError(f"Fichier d'entrée introuvable : {input_path}")

    print(f"[+] Chargement des événements depuis '{input_path}'...")
    events_df = load_events(input_path)

    print(f"[+] Agrégation en fenêtres temporelles ({args.window_seconds}s)...")
    windows_df = build_windows(events_df, window_seconds=args.window_seconds)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    windows_df.to_csv(output_path, index=False, encoding="utf-8")

    print(f"[OK] Succès : {len(windows_df)} fenêtres générées dans '{output_path}'.")
    print(f"    - Répartition labels fenêtres (0/1) : {dict(windows_df['label'].value_counts())}")
    print(f"    - Répartition par type d'activité : {dict(windows_df['activity_type'].value_counts())}")


if __name__ == "__main__":
    main()
