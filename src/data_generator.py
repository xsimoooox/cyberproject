"""Module de génération de journaux d'événements synthétiques.

Ce module permet de générer des séries temporelles d'événements système (fichiers)
de façon 100% déterministe et reproductible, sans aucune interaction réelle
avec le système de fichiers hôte.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
import yaml


EVENT_TYPES = ["file_create", "file_write", "file_rename", "file_delete"]


def _generate_scenario_events(
    scenario: Dict[str, Any],
    scenario_idx: int,
    base_time: datetime,
    rng: np.random.Generator,
    start_event_id: int,
) -> tuple[List[Dict[str, Any]], int]:
    """Génère les événements pour un scénario donné de manière déterministe.

    Args:
        scenario: Dictionnaire des paramètres du scénario.
        scenario_idx: Index numérique du scénario pour déterminer le PID.
        base_time: Horodatage de départ de la session.
        rng: Générateur pseudo-aléatoire NumPy initialisé avec une graine fixe.
        start_event_id: Compteur d'identifiant d'événement pour assurer l'unicité.

    Returns:
        tuple[list[dict], int]: Liste des enregistrements générés et nouveau compteur d'ID.
    """
    scenario_id = scenario["id"]
    activity_type = scenario["activity_type"]
    process_name = scenario.get("process_name", "generic.exe")
    duration_seconds = int(scenario.get("duration_seconds", 60))
    files_count = max(1, int(scenario.get("files_count", 10)))
    target_label = int(scenario.get("target_label", 0))

    # Règle de labellisation documentée
    if activity_type == "ransomware_like":
        label = 1
    elif activity_type in ("normal", "batch_legit"):
        label = 0
    else:  # ambiguous
        label = 1 if target_label == 1 else 0

    session_id = f"SES_{scenario_id}_01"
    process_id = 1000 + (scenario_idx * 100) + int(rng.integers(1, 50))

    events_per_sec_min, events_per_sec_max = scenario.get(
        "events_per_second_range", [1.0, 2.0]
    )
    total_events_target = int(
        duration_seconds * rng.uniform(events_per_sec_min, events_per_sec_max)
    )
    total_events_target = max(5, total_events_target)

    # Répartition des types d'événements
    event_probs = scenario.get("event_types_prob", [0.1, 0.7, 0.1, 0.1])
    # Normalisation au cas où la somme diffère légèrement de 1.0
    prob_sum = sum(event_probs)
    normalized_probs = [p / prob_sum for p in event_probs]

    source_extensions = scenario.get("source_extensions", [".txt", ".docx", ".pdf"])
    target_extensions = scenario.get("target_extensions", source_extensions)
    extension_change_rate = float(scenario.get("extension_change_rate", 0.0))
    write_ops_min, write_ops_max = scenario.get("write_ops_range", [1, 5])

    # Initialisation de l'état simulé des fichiers
    file_pool = {}
    for f_idx in range(files_count):
        file_name = f"doc_{f_idx:04d}"
        initial_ext = str(rng.choice(source_extensions))
        file_pool[file_name] = initial_ext

    file_keys = list(file_pool.keys())

    # Génération d'intervalles de temps croissants réguliers avec gigue
    delta_step = duration_seconds / total_events_target
    current_offset_sec = 0.0

    events: List[Dict[str, Any]] = []
    current_id = start_event_id

    for _ in range(total_events_target):
        # Incrément temporel monotone
        jitter = float(rng.uniform(0.5, 1.5)) * delta_step
        current_offset_sec += jitter
        event_time = base_time + timedelta(seconds=current_offset_sec)
        # Format ISO-8601 UTC strict
        time_str = event_time.strftime("%Y-%m-%dT%H:%M:%SZ")

        # Choix du fichier cible et de l'opération
        target_file = str(rng.choice(file_keys))
        current_ext = file_pool[target_file]

        event_type = str(
            rng.choice(EVENT_TYPES, p=normalized_probs)
        )

        ext_before = current_ext
        ext_after = current_ext
        write_ops = 0

        if event_type == "file_create":
            ext_before = "none"
            ext_after = current_ext if current_ext != "none" else str(rng.choice(source_extensions))
            file_pool[target_file] = ext_after
            write_ops = 1

        elif event_type == "file_delete":
            ext_before = current_ext
            ext_after = "none"
            file_pool[target_file] = "none"
            write_ops = 0

        elif event_type == "file_rename":
            should_change = rng.random() < extension_change_rate
            if should_change:
                ext_after = str(rng.choice(target_extensions))
            else:
                ext_after = current_ext
            file_pool[target_file] = ext_after
            write_ops = 1

        elif event_type == "file_write":
            ext_before = current_ext
            ext_after = current_ext
            write_ops = int(rng.integers(write_ops_min, write_ops_max + 1))

        event_record = {
            "event_id": f"evt_{current_id:08d}",
            "timestamp": time_str,
            "scenario_id": scenario_id,
            "session_id": session_id,
            "process_name": process_name,
            "process_id": process_id,
            "event_type": event_type,
            "extension_before": ext_before,
            "extension_after": ext_after,
            "write_ops": write_ops,
            "label": label,
            "activity_type": activity_type,
        }

        events.append(event_record)
        current_id += 1

    return events, current_id


def generate_dataset(config: Dict[str, Any], seed: int = 42) -> pd.DataFrame:
    """Génère un DataFrame d'événements synthétiques à partir d'une configuration.

    Cette fonction respecte strictement le contrat de reproductibilité :
    une même configuration avec la même graine (seed) produira toujours
    le même jeu de données.

    Args:
        config: Dictionnaire contenant la liste des scénarios (clé 'scenarios').
        seed: Graine pseudo-aléatoire pour la reproductibilité (défaut : 42).

    Returns:
        pd.DataFrame: Tableau conforme au schéma events.csv.
    """
    scenarios = config.get("scenarios", [])
    if not scenarios:
        raise ValueError("La configuration ne contient aucun scénario valide sous la clé 'scenarios'.")

    # Initialisation du générateur avec graine fixe
    rng = np.random.default_rng(seed)

    # Horodatage initial de référence (UTC)
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    all_events: List[Dict[str, Any]] = []
    event_counter = 1

    for idx, scenario in enumerate(scenarios):
        # Décalage de base entre scénarios pour éviter les chevauchements temporels
        scenario_base_time = base_time + timedelta(minutes=idx * 15)
        scenario_events, event_counter = _generate_scenario_events(
            scenario=scenario,
            scenario_idx=idx,
            base_time=scenario_base_time,
            rng=rng,
            start_event_id=event_counter,
        )
        all_events.extend(scenario_events)

    df = pd.DataFrame(all_events)

    # Forcer l'ordre strict des colonnes selon la spécification data_schema.md
    expected_columns = [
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

    return df[expected_columns]


def generate_events(
    n_scenarios: int | None = None,
    seed: int = 42,
    config_path: str | Path = "configs/scenarios.yaml",
) -> pd.DataFrame:
    """Génère des événements synthétiques en chargeant la configuration YAML.

    Args:
        n_scenarios: Nombre de scénarios à inclure (si None, tous les scénarios du fichier).
        seed: Graine pseudo-aléatoire pour la reproductibilité.
        config_path: Chemin vers le fichier scenarios.yaml.

    Returns:
        pd.DataFrame: Événements générés conformes au schéma.
    """
    path = Path(config_path)
    if not path.is_absolute():
        # Essayer chemin relatif ou relatif à la racine du projet
        if not path.exists():
            root_candidate = Path(__file__).parent.parent / config_path
            if root_candidate.exists():
                path = root_candidate

    with open(path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    if n_scenarios is not None and "scenarios" in config:
        config = dict(config)
        config["scenarios"] = config["scenarios"][:int(n_scenarios)]

    return generate_dataset(config, seed=seed)


def main() -> None:
    """Point d'entrée en ligne de commande pour générer events.csv."""
    parser = argparse.ArgumentParser(
        description="Générateur de journaux d'événements synthétiques (Ransomware Behavior Detection)."
    )
    parser.add_argument(
        "--config",
        type=str,
        default="configs/scenarios.yaml",
        help="Chemin vers le fichier de configuration des scénarios YAML.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Graine pseudo-aléatoire (défaut : 42).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="data/events.csv",
        help="Chemin du fichier de sortie CSV (défaut : data/events.csv).",
    )

    args = parser.parse_args()

    config_path = Path(args.config)
    if not config_path.exists():
        raise FileNotFoundError(f"Fichier de configuration introuvable : {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    print(f"[+] Génération du dataset à partir de '{config_path}' avec seed={args.seed}...")
    df = generate_dataset(config, seed=args.seed)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False, encoding="utf-8")

    print(f"[OK] Succès : {len(df)} événements générés et sauvegardés dans '{output_path}'.")
    print(f"    - Scénarios uniques : {df['scenario_id'].nunique()}")
    print(f"    - Types d'activité : {dict(df['activity_type'].value_counts())}")
    print(f"    - Répartition labels (0/1) : {dict(df['label'].value_counts())}")


if __name__ == "__main__":
    main()
