"""
src/data_generator_api.py
-------------------------
API d'orchestration pour la régénération contrôlée et sécurisée de données synthétiques.
Garantit :
- Réutilisation du générateur data_generator.py existant (aucune duplication de logique).
- Sauvegarde atomique avec backup horodaté dans data/backup/.
- Écriture atomique (fichier temporaire puis remplacement direct).
- Génération déterministe avec graine (seed).
- Scénarios prédéfinis :
  * 'mixed' (défaut)
  * 'quiet' (uniquement des scénarios normaux, sans ransomware)
  * 'single_rw' (un seul ransomware_like parmi des normaux)
  * 'multi_rw' (plusieurs ransomware_like)
  * 'intense_backup' (batch_legit intensif pour éprouver les faux positifs)
"""

from __future__ import annotations

import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pandas as pd
import yaml

try:
    from src.data_generator import generate_dataset
except ImportError:
    from data_generator import generate_dataset


SCENARIO_PROFILES = {
    "mixed": {
        "description": "Mixte équilibré (normaux, batch, ambigu et ransomware)",
        "filter": lambda s: True,
    },
    "quiet": {
        "description": "Calme : aucune anomalie, uniquement des applications légitimes",
        "filter": lambda s: s.get("activity_type") in ("normal", "batch_legit") and s.get("target_label", 0) == 0,
    },
    "single_rw": {
        "description": "Un seul ransomware_like au milieu d'activités légitimes",
        "filter_mode": "single_rw",
    },
    "multi_rw": {
        "description": "Plusieurs ransomware_like avec profils variés",
        "filter": lambda s: True,
    },
    "intense_backup": {
        "description": "Sauvegarde légitime intense pour évaluer la résistance aux faux positifs",
        "filter": lambda s: s.get("activity_type") in ("normal", "batch_legit"),
    },
}


def build_scenario_config(
    base_config_path: str | Path = "configs/scenarios.yaml",
    scenario_preset: str = "mixed",
    n_apps: int = 15,
    profile_mix: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """Prépare la liste filtrée des scénarios à partir de scenarios.yaml."""
    path = Path(base_config_path)
    if not path.is_absolute() and not path.exists():
        path = Path(__file__).parent.parent / base_config_path

    with open(path, "r", encoding="utf-8") as f:
        full_cfg = yaml.safe_load(f)

    all_scenarios = list(full_cfg.get("scenarios", []))

    if scenario_preset == "quiet":
        filtered = [s for s in all_scenarios if s.get("activity_type") in ("normal", "batch_legit")]
    elif scenario_preset == "single_rw":
        norm = [s for s in all_scenarios if s.get("activity_type") == "normal"]
        rw = [s for s in all_scenarios if s.get("activity_type") == "ransomware_like"][:1]
        filtered = norm[: max(1, n_apps - 1)] + rw
    elif scenario_preset == "intense_backup":
        batch = [s for s in all_scenarios if s.get("activity_type") == "batch_legit"]
        norm = [s for s in all_scenarios if s.get("activity_type") == "normal"]
        filtered = batch + norm
    else:
        filtered = all_scenarios

    # Limiter au nombre d'applications demandé
    final_scenarios = filtered[: max(2, n_apps)]
    return {"version": "1.0", "scenarios": final_scenarios}


def regenerate_synthetic_data(
    output_path: str | Path = "data/events.csv",
    seed: int = 42,
    n_apps: int = 15,
    scenario_preset: str = "mixed",
    base_config_path: str | Path = "configs/scenarios.yaml",
) -> Tuple[Path, Dict[str, Any]]:
    """Génère de manière atomique et sécurisée un nouveau jeu events.csv avec backup.

    Args:
        output_path: Chemin du fichier cible (data/events.csv).
        seed: Graine pseudo-aléatoire pour la reproductibilité.
        n_apps: Nombre de scénarios / applications simulées.
        scenario_preset: Profil de scénario parmi SCENARIO_PROFILES.
        base_config_path: Fichier YAML modèle des scénarios.

    Returns:
        Tuple[Path, dict]: Chemin du fichier produit et dictionnaire résumé.
    """
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    # 1. Sauvegarde de l'ancien fichier si présent
    backup_path = None
    if out.exists() and out.is_file():
        backup_dir = out.parent / "backup"
        backup_dir.mkdir(parents=True, exist_ok=True)
        timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = backup_dir / f"events_{timestamp_str}.csv"
        shutil.copy2(out, backup_path)

    # 2. Construction de la configuration de scénarios
    cfg = build_scenario_config(
        base_config_path=base_config_path,
        scenario_preset=scenario_preset,
        n_apps=n_apps,
    )

    # 3. Génération du DataFrame
    df = generate_dataset(cfg, seed=int(seed))

    # 4. Écriture atomique (fichier temporaire dans le même dossier puis atomic replace)
    temp_fd, temp_file = tempfile.mkstemp(dir=str(out.parent), suffix=".tmp")
    os.close(temp_fd)
    try:
        df.to_csv(temp_file, index=False, encoding="utf-8")
        shutil.move(temp_file, out)
    except Exception:
        if os.path.exists(temp_file):
            os.remove(temp_file)
        raise

    # 5. Résumé analytique du nouveau jeu de données
    summary = {
        "seed": int(seed),
        "preset": scenario_preset,
        "n_apps": int(df["process_id"].nunique() if "process_id" in df.columns else n_apps),
        "total_events": len(df),
        "backup_path": str(backup_path) if backup_path else None,
        "activity_breakdown": dict(df["activity_type"].value_counts()),
        "label_breakdown": dict(df["label"].value_counts()),
    }

    return out, summary
