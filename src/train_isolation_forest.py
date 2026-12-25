"""Module d'entraînement et d'inférence pour Isolation Forest (Détection non supervisée).

L'algorithme Isolation Forest isole les anomalies en partitionnant récursivement
l'espace des caractéristiques. Les points anormaux (peu fréquents et éloignés)
sont isolés plus rapidement (profondeur d'arbre plus faible) que les points normaux.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple, Union

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from src.feature_engineering import AUTHORIZED_FEATURES, get_feature_matrix


def train_if(
    X_train: pd.DataFrame,
    contamination: Union[str, float] = 0.08,
    n_estimators: int = 150,
    random_state: int = 42,
    model_path: Optional[str] = "models/isolation_forest.joblib",
) -> Pipeline:
    """Entraîne un pipeline Isolation Forest avec normalisation ajustée sur le Train.

    RÈGLES DE RIGUEUR ML & CYBER :
    1. Le scaler (RobustScaler, résistant aux valeurs extrêmes d'écritures I/O)
       est ajusté STRICTEMENT sur X_train pour éviter toute fuite de données.
    2. Les variables fournies doivent respecter la nomenclature AUTHORIZED_FEATURES.
    3. Le paramètre 'contamination' représente une estimation a priori de la fraction
       d'anomalies dans le jeu d'entraînement. En pratique cyber, cette valeur est souvent
       imprécise : le seuil effectif de coupure doit donc TOUJOURS être calibré sur un
       jeu de VALIDATION distinct plutôt que de faire confiance au seuil par défaut.

    Args:
        X_train: Matrice des features autorisées pour l'entraînement.
        contamination: Proportion estimée d'anomalies ou 'auto' (défaut : 0.08).
        n_estimators: Nombre d'arbres dans la forêt (défaut : 150).
        random_state: Graine pour la reproductibilité (défaut : 42).
        model_path: Chemin optionnel de sauvegarde du pipeline avec joblib.

    Returns:
        Pipeline: Pipeline Scikit-Learn contenant ('scaler', RobustScaler) et ('model', IsolationForest).
    """
    # Validation stricte des features
    X_clean = get_feature_matrix(X_train)

    pipeline = Pipeline([
        ("scaler", RobustScaler()),
        (
            "model",
            IsolationForest(
                n_estimators=n_estimators,
                contamination=contamination,
                random_state=random_state,
                n_jobs=-1,
            ),
        ),
    ])

    # Ajustement sur le Train uniquement
    pipeline.fit(X_clean)

    # Sauvegarde du modèle sérialisé
    if model_path:
        out_file = Path(model_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, out_file)

    return pipeline


def score_if(
    pipeline: Pipeline,
    X: pd.DataFrame,
) -> np.ndarray:
    """Calcule les scores d'anomalie normalisés pour Isolation Forest.

    CONVENTION CYBERSÉCURITÉ :
    Par défaut dans Scikit-Learn, `score_samples` produit des valeurs négatives
    où les valeurs les plus basses indiquent des anomalies.
    Cette fonction inverse et transforme les scores pour respecter la convention :
    PLUS LE SCORE EST ÉLEVÉ, PLUS LE COMPORTEMENT EST ANORMAL.

    Le score est retourné sous forme normalisée dans l'intervalle [0.0, 1.0].

    Args:
        pipeline: Pipeline entraîné (Scaler + IsolationForest).
        X: Matrice de caractéristiques.

    Returns:
        np.ndarray: Vecteur 1D de scores d'anomalie dans [0, 1].
    """
    X_clean = get_feature_matrix(X)
    X_scaled = pipeline.named_steps["scaler"].transform(X_clean)
    model: IsolationForest = pipeline.named_steps["model"]

    # decision_function : positif pour inlier (normal), négatif pour outlier (anormal)
    raw_decisions = model.decision_function(X_scaled)

    # Inversion : plus grand = plus anormal
    inverted_scores = -raw_decisions

    # Normalisation sigmoïde centrée pour projeter proprement dans [0, 1]
    # sans saturer brutalement
    scores_0_1 = 1.0 / (1.0 + np.exp(-4.0 * inverted_scores))

    return np.asarray(scores_0_1, dtype=float)
