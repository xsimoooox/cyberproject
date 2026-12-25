"""Module d'entraînement et d'inférence pour Random Forest (Supervisé de référence).

Random Forest sert d'étalon comparatif supervisé. Entraîné avec des labels,
il bénéficie d'une connaissance explicite de la cible malveillante (label=1).
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.feature_engineering import AUTHORIZED_FEATURES, get_feature_matrix


def train_rf(
    X_train: pd.DataFrame,
    y_train: pd.Series | np.ndarray,
    n_estimators: int = 100,
    random_state: int = 42,
    model_path: Optional[str] = "models/random_forest.joblib",
) -> Pipeline:
    """Entraîne un pipeline Random Forest supervisé avec gestion du déséquilibre.

    RÈGLES DE RIGUEUR ML & CYBER :
    1. 'class_weight=balanced' compense automatiquement le déséquilibre naturel
       entre le volume élevé d'activités saines et la rareté relative des fenêtres malveillantes.
    2. Le StandardScaler est ajusté EXCLUSIVEMENT sur X_train.
    3. Les variables prédictives sont validées via get_feature_matrix (7 features autorisées).

    Args:
        X_train: Matrice de caractéristiques d'entraînement.
        y_train: Cibles binaires (0: bénin, 1: suspect).
        n_estimators: Nombre d'arbres de décision (défaut : 100).
        random_state: Graine pour la reproductibilité (défaut : 42).
        model_path: Chemin de sauvegarde avec joblib.

    Returns:
        Pipeline: Pipeline Scikit-Learn contenant ('scaler', StandardScaler) et ('model', RandomForestClassifier).
    """
    X_clean = get_feature_matrix(X_train)
    y_clean = np.asarray(y_train, dtype=int)

    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        (
            "model",
            RandomForestClassifier(
                n_estimators=n_estimators,
                class_weight="balanced",
                random_state=random_state,
                n_jobs=-1,
            ),
        ),
    ])

    pipeline.fit(X_clean, y_clean)

    if model_path:
        out_file = Path(model_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, out_file)

    return pipeline


def score_rf(
    pipeline: Pipeline,
    X: pd.DataFrame,
) -> np.ndarray:
    """Calcule les probabilités prédites d'appartenir à la classe suspecte (label=1).

    Args:
        pipeline: Pipeline Random Forest entraîné.
        X: Matrice de caractéristiques.

    Returns:
        np.ndarray: Probabilités d'anomalie dans [0.0, 1.0].
    """
    X_clean = get_feature_matrix(X)
    probabilities = pipeline.predict_proba(X_clean)

    # Extraction de la probabilité de la classe 1 (suspect)
    if probabilities.shape[1] == 2:
        return probabilities[:, 1]
    # Cas dégénéré (une seule classe dans le train)
    return probabilities[:, 0]


def get_feature_importances(
    pipeline: Pipeline,
    feature_names: Optional[List[str]] = None,
) -> pd.DataFrame:
    """Extrait l'importance relative des caractéristiques (MDI / Gini).

    ⚠️ MISE EN GARDE MÉTHODOLOGIQUE SUR LA CAUSALITÉ :
    L'importance calculée (Gini Impurity Decrease) indique uniquement quelles features
    ont été les plus utiles à l'arbre pour scinder les données de CE dataset simulé.
    Elle ne prouve EN AUCUN CAS une relation de causalité malveillante :
    par exemple, un score élevé pour 'ext_change_ratio' montre une corrélation forte
    dans nos scénarios, mais ne signifie pas qu'un attaquant réel est obligé de renommer
    ses fichiers (ex: ransomware in-place sans renommage).

    Args:
        pipeline: Pipeline Random Forest entraîné.
        feature_names: Noms ordonnés des caractéristiques (défaut : AUTHORIZED_FEATURES).

    Returns:
        pd.DataFrame: Tableau ordonné par importance décroissante.
    """
    names = feature_names or AUTHORIZED_FEATURES
    model: RandomForestClassifier = pipeline.named_steps["model"]

    importances = model.feature_importances_
    df_imp = pd.DataFrame({
        "feature": names,
        "importance": importances,
    }).sort_values(by="importance", ascending=False).reset_index(drop=True)

    return df_imp
