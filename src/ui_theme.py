"""
src/ui_theme.py
----------------
Palette de couleurs, design tokens, styles CSS et composants HTML
pour le thème clair sobre et professionnel du Dashboard de Surveillance en Direct.
Respect strict des contrastes WCAG AA et de l'accessibilité (symbole + texte + couleur).
"""

from __future__ import annotations
from typing import Dict, Any

# ---------------------------------------------------------------------------
# Palette de couleurs (Light theme)
# ---------------------------------------------------------------------------
PALETTE = {
    "bg_main": "#F7F8FA",
    "bg_card": "#FFFFFF",
    "bg_card_subtle": "#F1F5F9",
    "border": "#E2E8F0",
    "border_strong": "#CBD5E1",
    "text_primary": "#1F2937",
    "text_secondary": "#64748B",
    "text_muted": "#94A3B8",
    "primary": "#2563EB",
    "primary_hover": "#1D4ED8",
    # États (WCAG AA compliant contrast sur fond clair)
    "state_pending": {
        "bg": "#F1F5F9",
        "border": "#CBD5E1",
        "text": "#475569",
        "badge_bg": "#E2E8F0",
        "badge_text": "#334155",
        "symbol": "⚪",
        "label": "En attente",
    },
    "state_normal": {
        "bg": "#F0FDF4",
        "border": "#86EFAC",
        "text": "#166534",
        "badge_bg": "#DCFCE7",
        "badge_text": "#15803D",
        "symbol": "✅",
        "label": "Normale",
    },
    "state_anomaly": {
        "bg": "#FEFCE8",
        "border": "#FDE047",
        "text": "#854D0E",
        "badge_bg": "#FEF08A",
        "badge_text": "#713F12",
        "symbol": "🟡",
        "label": "Anormale (surveillée)",
    },
    "state_investigate": {
        "bg": "#FEF2F2",
        "border": "#FCA5A5",
        "text": "#991B1B",
        "badge_bg": "#FEE2E2",
        "badge_text": "#B91C1C",
        "symbol": "🔴",
        "label": "À investiguer",
    },
}

# ---------------------------------------------------------------------------
# CSS injecté dans Streamlit
# ---------------------------------------------------------------------------
THEME_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    color: #1F2937;
}

.stApp {
    background-color: #F7F8FA !important;
}

/* Bandeau permanent de sécurité */
.security-banner {
    background: #FFFBEB;
    border-left: 4px solid #D97706;
    border-radius: 6px;
    padding: 10px 16px;
    margin-bottom: 16px;
    color: #92400E;
    font-size: 0.88rem;
    font-weight: 500;
    display: flex;
    align-items: center;
    gap: 8px;
    box-shadow: 0 1px 2px rgba(0,0,0,0.04);
}

/* Cartes KPI et application */
.rbd-card {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 16px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.05);
    transition: all 0.15s ease-in-out;
}
.rbd-card:hover {
    border-color: #CBD5E1;
    box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.08);
}

.rbd-card-clickable {
    cursor: pointer;
}

/* Badges d'état */
.badge-state {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 9999px;
    font-size: 0.82rem;
    font-weight: 600;
    line-height: 1;
}

.badge-pending {
    background-color: #E2E8F0;
    color: #334155;
    border: 1px solid #CBD5E1;
}
.badge-normal {
    background-color: #DCFCE7;
    color: #15803D;
    border: 1px solid #86EFAC;
}
.badge-anomaly {
    background-color: #FEF08A;
    color: #713F12;
    border: 1px solid #FDE047;
}
.badge-investigate {
    background-color: #FEE2E2;
    color: #B91C1C;
    border: 1px solid #FCA5A5;
}

/* Mini barre de score */
.score-track {
    background-color: #E2E8F0;
    border-radius: 9999px;
    height: 7px;
    width: 100%;
    overflow: hidden;
    margin-top: 6px;
}
.score-fill {
    height: 100%;
    border-radius: 9999px;
    transition: width 0.3s ease;
}

/* Tableau actuel vs habituel */
.comparison-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.86rem;
    margin: 12px 0;
}
.comparison-table th {
    background-color: #F8FAFC;
    color: #475569;
    font-weight: 600;
    text-align: left;
    padding: 8px 12px;
    border-bottom: 2px solid #E2E8F0;
}
.comparison-table td {
    padding: 8px 12px;
    border-bottom: 1px solid #F1F5F9;
    color: #1E293B;
}

/* Indicateur de statut live */
.live-status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 12px;
    border-radius: 9999px;
    font-weight: 600;
    font-size: 0.85rem;
}
.status-inactive {
    background-color: #F1F5F9;
    color: #475569;
    border: 1px solid #CBD5E1;
}
.status-active {
    background-color: #DCFCE7;
    color: #166534;
    border: 1px solid #86EFAC;
}
.status-paused {
    background-color: #FEF3C7;
    color: #92400E;
    border: 1px solid #FCD34D;
}
</style>
"""


def render_security_banner() -> str:
    """Génère le HTML du bandeau de sécurité permanent."""
    return (
        '<div class="security-banner">'
        '<span>🛡️</span>'
        '<div><strong>Mode simulation, données synthétiques</strong> — '
        'Prototype académique défensif à lecture seule. Aucun vrai fichier n\'est touché. '
        'Une anomalie n\'est jamais une attaque confirmée : uniquement un comportement à investiguer.</div>'
        '</div>'
    )


def get_state_badge_html(state_key: str) -> str:
    """Retourne le badge HTML accessible pour un état donné."""
    info = PALETTE.get(f"state_{state_key}", PALETTE["state_pending"])
    css_class = f"badge-{state_key}"
    return f'<span class="badge-state {css_class}">{info["symbol"]} {info["label"]}</span>'


def get_plotly_layout_template() -> Dict[str, Any]:
    """Configuration Plotly pour le thème clair sobre."""
    return {
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"family": "Inter, sans-serif", "color": "#1F2937"},
        "xaxis": {
            "gridcolor": "#E2E8F0",
            "zerolinecolor": "#CBD5E1",
            "linecolor": "#CBD5E1",
        },
        "yaxis": {
            "gridcolor": "#E2E8F0",
            "zerolinecolor": "#CBD5E1",
            "linecolor": "#CBD5E1",
        },
        "margin": {"l": 40, "r": 20, "t": 40, "b": 40},
    }
