"""Script d'entraînement et d'évaluation comparative de bout en bout.

Exécute le pipeline complet selon les règles de rigueur scientifique :
1. Découpage Train / Validation / Test STRICTEMENT par scénario.
2. Entraînement des pipelines (Isolation Forest & Random Forest).
3. Calibration des seuils STRICTEMENT sur le jeu de VALIDATION.
4. Évaluation unique sur le jeu de TEST.
5. Décomposition des erreurs par type d'activité et calcul du délai de détection.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import numpy as np
import pandas as pd

from src.anomaly_detection import calibrate_threshold, decide, split_by_scenario
from src.evaluation import calculate_detection_delay, evaluate, evaluate_by_activity_type
from src.feature_engineering import AUTHORIZED_FEATURES, get_feature_matrix
from src.train_isolation_forest import score_if, train_if
from src.train_random_forest import get_feature_importances, score_rf, train_rf


def run_pipeline(
    windows_path: str = "data/windows.csv",
    seed: int = 42,
    output_report_path: str = "reports/evaluation_results.json",
) -> Dict[str, Any]:
    """Exécute l'entraînement, la calibration et l'évaluation comparative."""
    print("=" * 80)
    print("PIPELINE D'ENTRAÎNEMENT ET D'ÉVALUATION COMPARATIVE (ÉTAPE 3/5)")
    print("=" * 80)

    # 1. Chargement des données
    df_windows = pd.read_csv(windows_path)
    print(f"[+] Fenêtres chargées : {len(df_windows)} depuis '{windows_path}'.")
    print(f"    - Scénarios totaux : {df_windows['scenario_id'].nunique()}")

    # 2. Découpage par scénario sans fuite (60% Train, 20% Val, 20% Test)
    df_train, df_val, df_test = split_by_scenario(
        df_windows, ratios=(0.6, 0.2, 0.2), seed=seed
    )
    print(f"\n[+] Partitionnement stratifié par scénario (seed={seed}) :")
    print(f"    - Train : {len(df_train)} fenêtres ({df_train['scenario_id'].nunique()} scénarios)")
    print(f"    - Val   : {len(df_val)} fenêtres ({df_val['scenario_id'].nunique()} scénarios)")
    print(f"    - Test  : {len(df_test)} fenêtres ({df_test['scenario_id'].nunique()} scénarios)")

    X_train = get_feature_matrix(df_train)
    y_train = df_train["label"].values

    X_val = get_feature_matrix(df_val)
    y_val = df_val["label"].values

    X_test = get_feature_matrix(df_test)
    y_test = df_test["label"].values

    # --------------------------------------------------------------------------
    # 3. MODÈLE 1 : ISOLATION FOREST (NON SUPERVISÉ / SEMI-SUPERVISÉ)
    # --------------------------------------------------------------------------
    print("\n" + "-" * 80)
    print("1. ENTRAÎNEMENT D'ISOLATION FOREST")
    print("-" * 80)
    # Entraînement sur les activités normales du train pour modéliser la normalité
    train_normal_mask = df_train["label"] == 0
    X_train_normal = X_train[train_normal_mask]
    print(f"[+] Entraînement sur {len(X_train_normal)} fenêtres saines de référence...")

    pipeline_if = train_if(
        X_train_normal,
        contamination=0.05,
        n_estimators=150,
        random_state=seed,
        model_path="models/isolation_forest.joblib",
    )
    print("[OK] Pipeline Isolation Forest sauvegardé dans 'models/isolation_forest.joblib'.")

    # Inférence sur Validation
    scores_if_val = score_if(pipeline_if, X_val)

    # Calibration du seuil STRICTEMENT sur la validation
    threshold_if = calibrate_threshold(scores_if_val, y_val, metric="f1")
    print(f"[+] Seuil Isolation Forest calibré sur la VALIDATION : {threshold_if:.4f}")

    # Évaluation UNIQUE sur le jeu de TEST
    scores_if_test = score_if(pipeline_if, X_test)
    preds_if_test = decide(scores_if_test, threshold=threshold_if)

    metrics_if = evaluate(y_test, preds_if_test)
    breakdown_if = evaluate_by_activity_type(df_test, preds_if_test)
    delay_if = calculate_detection_delay(df_test, preds_if_test)

    # --------------------------------------------------------------------------
    # 4. MODÈLE 2 : RANDOM FOREST (SUPERVISÉ DE RÉFÉRENCE)
    # --------------------------------------------------------------------------
    print("\n" + "-" * 80)
    print("2. ENTRAÎNEMENT DE RANDOM FOREST (SUPERVISÉ)")
    print("-" * 80)
    pipeline_rf = train_rf(
        X_train,
        y_train,
        n_estimators=100,
        random_state=seed,
        model_path="models/random_forest.joblib",
    )
    print("[OK] Pipeline Random Forest sauvegardé dans 'models/random_forest.joblib'.")

    # Inférence sur Validation
    scores_rf_val = score_rf(pipeline_rf, X_val)

    # Calibration du seuil sur la validation
    threshold_rf = calibrate_threshold(scores_rf_val, y_val, metric="f1")
    print(f"[+] Seuil Random Forest calibré sur la VALIDATION : {threshold_rf:.4f}")

    # Évaluation UNIQUE sur le jeu de TEST
    scores_rf_test = score_rf(pipeline_rf, X_test)
    preds_rf_test = decide(scores_rf_test, threshold=threshold_rf)

    metrics_rf = evaluate(y_test, preds_rf_test)
    breakdown_rf = evaluate_by_activity_type(df_test, preds_rf_test)
    delay_rf = calculate_detection_delay(df_test, preds_rf_test)

    # Importance des variables
    feature_importances = get_feature_importances(pipeline_rf, AUTHORIZED_FEATURES)

    # --------------------------------------------------------------------------
    # 5. RESTITUTION COMPARATIVE DES RÉSULTATS
    # --------------------------------------------------------------------------
    print("\n" + "=" * 80)
    print("TABLEAU COMPARATIF SUR LES MÊMES SCÉNARIOS DE TEST (ÉVALUÉ UNE SEULE FOIS)")
    print("=" * 80)
    comparison_table = pd.DataFrame([
        {
            "Modèle": "Isolation Forest (Non-sup)",
            "Seuil Validé": round(threshold_if, 4),
            "Précision": metrics_if["precision"],
            "Rappel": metrics_if["recall"],
            "F1-Score": metrics_if["f1"],
            "FPR (Faux Positifs)": metrics_if["false_positive_rate"],
            "Spécificité": metrics_if["specificity"],
            "Délai Moyen (MTTD)": f"{delay_if['mean_delay_seconds']}s",
        },
        {
            "Modèle": "Random Forest (Supervisé)",
            "Seuil Validé": round(threshold_rf, 4),
            "Précision": metrics_rf["precision"],
            "Rappel": metrics_rf["recall"],
            "F1-Score": metrics_rf["f1"],
            "FPR (Faux Positifs)": metrics_rf["false_positive_rate"],
            "Spécificité": metrics_rf["specificity"],
            "Délai Moyen (MTTD)": f"{delay_rf['mean_delay_seconds']}s",
        },
    ]).set_index("Modèle")
    print(comparison_table.to_string())

    print("\n" + "-" * 80)
    print("VENTILATION DES ERREURS PAR TYPE D'ACTIVITÉ (TEST) : ISOLATION FOREST")
    print("-" * 80)
    print(breakdown_if.to_string())

    print("\n" + "-" * 80)
    print("VENTILATION DES ERREURS PAR TYPE D'ACTIVITÉ (TEST) : RANDOM FOREST")
    print("-" * 80)
    print(breakdown_rf.to_string())

    print("\n" + "-" * 80)
    print("IMPORTANCE DES VARIABLES (RANDOM FOREST)")
    print("-" * 80)
    print(feature_importances.to_string(index=False))

    # 6. Sauvegarde du rapport JSON
    results = {
        "isolation_forest": {
            "threshold_calibrated_on_val": threshold_if,
            "test_metrics": metrics_if,
            "test_breakdown": breakdown_if.reset_index().to_dict(orient="records"),
            "detection_delay": delay_if,
        },
        "random_forest": {
            "threshold_calibrated_on_val": threshold_rf,
            "test_metrics": metrics_rf,
            "test_breakdown": breakdown_rf.reset_index().to_dict(orient="records"),
            "detection_delay": delay_rf,
            "feature_importances": feature_importances.to_dict(orient="records"),
        },
        "scenarios_test": sorted(df_test["scenario_id"].unique()),
    }

    out_json = Path(output_report_path)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(f"\n[OK] Rapport d'évaluation complet enregistré dans '{out_json}'.")
    return results


def main() -> None:
    """Point d'entrée principal."""
    run_pipeline()


if __name__ == "__main__":
    main()
