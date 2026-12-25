"""Script d'analyse exploratoire des données (EDA) pour Ransomware Behavior Detection.

Ce script analyse le fichier data/windows.csv, calcule les statistiques descriptives,
la matrice de corrélation des 7 features autorisées, et génère des graphiques interactifs
Plotly sauvegardés dans reports/figures/.
"""

from __future__ import annotations

from pathlib import Path
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from src.feature_engineering import AUTHORIZED_FEATURES, get_feature_matrix


def run_exploratory_analysis(
    windows_path: str = "data/windows.csv",
    output_dir: str = "reports/figures",
) -> dict:
    """Exécute l'analyse exploratoire complète sur les fenêtres d'activité."""
    path = Path(windows_path)
    if not path.is_file():
        raise FileNotFoundError(f"Fichier de fenêtres introuvable : {path}")

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[+] Chargement de '{path}' pour analyse exploratoire...")
    df = pd.read_csv(path)

    # 1. Matrice des features autorisées
    X = get_feature_matrix(df)
    activity_series = df["activity_type"]

    # 2. Statistiques descriptives par type d'activité
    print("\n" + "=" * 80)
    print("STATISTIQUES DESCRIPTIVES PAR TYPE D'ACTIVITÉ (Moyennes)")
    print("=" * 80)
    mean_stats = df.groupby("activity_type")[AUTHORIZED_FEATURES].mean().round(2)
    print(mean_stats.to_string())

    print("\n" + "=" * 80)
    print("STATISTIQUES DESCRIPTIVES PAR TYPE D'ACTIVITÉ (Médianes)")
    print("=" * 80)
    median_stats = df.groupby("activity_type")[AUTHORIZED_FEATURES].median().round(2)
    print(median_stats.to_string())

    # 3. Matrice de corrélation
    corr_matrix = X.corr().round(3)
    print("\n" + "=" * 80)
    print("MATRICE DE CORRÉLATION (Pearson) ENTRE LES 7 FEATURES")
    print("=" * 80)
    print(corr_matrix.to_string())

    # 4. Génération des graphiques Plotly
    # Figure 1 : Matrice de corrélation (Heatmap)
    fig_corr = px.imshow(
        corr_matrix,
        text_auto=True,
        aspect="auto",
        color_continuous_scale="RdBu_r",
        zmin=-1,
        zmax=1,
        title="Matrice de Corrélation des Caractéristiques Comportementales (Pearson)",
    )
    fig_corr.update_layout(
        font=dict(family="sans-serif", size=12),
        margin=dict(l=40, r=40, t=60, b=40),
    )
    corr_html = out_dir / "correlation_heatmap.html"
    fig_corr.write_html(str(corr_html))
    print(f"[OK] Heatmap de corrélation générée : {corr_html}")

    # Figure 2 : Scatter Plot 2D Clé : write_rate vs ext_change_ratio
    fig_scatter = px.scatter(
        df,
        x="write_rate",
        y="ext_change_ratio",
        color="activity_type",
        size="files_modified",
        hover_data=["process_name", "scenario_id", "files_modified_delta"],
        color_discrete_map={
            "normal": "#2ecc71",         # Vert
            "batch_legit": "#3498db",     # Bleu
            "ambiguous": "#f39c12",       # Orange
            "ransomware_like": "#e74c3c", # Rouge
        },
        title="Débit d'écriture (write_rate) vs Ratio de Renommage (ext_change_ratio)",
        labels={
            "write_rate": "Taux d'opérations d'écriture par seconde (write_rate)",
            "ext_change_ratio": "Ratio de modification d'extensions (ext_change_ratio)",
            "activity_type": "Type d'activité",
        },
    )
    fig_scatter.update_layout(template="plotly_white")
    scatter_html = out_dir / "scatter_writes_vs_extensions.html"
    fig_scatter.write_html(str(scatter_html))
    print(f"[OK] Graphique de dispersion 2D généré : {scatter_html}")

    # Figure 3 : Distributions en boîte à moustaches (Boxplots) par feature
    for feature in ["write_rate", "ext_change_ratio", "files_modified"]:
        fig_box = px.box(
            df,
            x="activity_type",
            y=feature,
            color="activity_type",
            color_discrete_map={
                "normal": "#2ecc71",
                "batch_legit": "#3498db",
                "ambiguous": "#f39c12",
                "ransomware_like": "#e74c3c",
            },
            title=f"Distribution de la feature '{feature}' par type d'activité",
            points="all",
        )
        fig_box.update_layout(template="plotly_white")
        box_html = out_dir / f"boxplot_{feature}.html"
        fig_box.write_html(str(box_html))

    print(f"[OK] Boîtes à moustaches générées dans '{out_dir}'.")

    return {
        "mean_stats": mean_stats,
        "median_stats": median_stats,
        "corr_matrix": corr_matrix,
    }


def main() -> None:
    """Point d'entrée du script d'analyse exploratoire."""
    run_exploratory_analysis()


if __name__ == "__main__":
    main()
