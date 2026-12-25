"""
app.py
------
Dashboard de surveillance en direct — Ransomware Behavior Detection (prototype académique).
Thème clair moderne, accessible WCAG AA (symbole + texte + couleur).
Deux vues synchronisées du même moteur : Cartes & Triage, avec dossier complet d'application
et panneau d'options latéral pour régénération et réglage des seuils.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ---------------------------------------------------------------------------
# Configuration du chemin src
# ---------------------------------------------------------------------------
ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))

from alert_engine import (
    SCORE_THRESHOLD_ANOMALY,
    SCORE_THRESHOLD_INVESTIGATE,
    THRESHOLD_WRITE_COUNT_HIGH,
    THRESHOLD_EXT_CHANGE_HIGH,
    THRESHOLD_FILES_MODIFIED,
    THRESHOLD_UNIQUE_EXT,
    THRESHOLD_WRITE_RATE_HIGH,
    THRESHOLD_DELTA_HIGH,
)
from data_generator import generate_events
from data_generator_api import SCENARIO_PROFILES, regenerate_synthetic_data
from data_loader import load_events
from event_source import CsvSource, EventSource, SimulatedSource
from live_monitor import AppState, LiveMonitor
from ui_theme import (
    PALETTE,
    THEME_CSS,
    get_plotly_layout_template,
    get_state_badge_html,
    render_security_banner,
)

logging.basicConfig(level=logging.WARNING)

# ---------------------------------------------------------------------------
# Configuration de la page Streamlit
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="RBD Live Monitor — Surveillance en Direct",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(THEME_CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Chemins des données et modèles
# ---------------------------------------------------------------------------
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
EVENTS_PATH = DATA_DIR / "events.csv"
WINDOWS_PATH = DATA_DIR / "windows.csv"
EVAL_PATH = REPORTS_DIR / "evaluation_results.json"


@st.cache_resource(show_spinner=False)
def _load_ml_model():
    """Charge le modèle Isolation Forest entraîné s'il existe."""
    import joblib
    p = MODELS_DIR / "isolation_forest_pipeline.pkl"
    if p.exists():
        try:
            return joblib.load(str(p))
        except Exception:
            return None
    return None


# ---------------------------------------------------------------------------
# Initialisation de la Session Streamlit
# ---------------------------------------------------------------------------
if "monitor" not in st.session_state:
    st.session_state.monitor = LiveMonitor(
        window_seconds=10,
        threshold_score=0.55,
        consecutive_windows_to_investigate=2,
        quiet_windows_hysteresis=3,
        model=_load_ml_model(),
    )

if "source" not in st.session_state:
    if EVENTS_PATH.exists():
        df_ev = pd.read_csv(EVENTS_PATH)
        st.session_state.source = SimulatedSource(df_ev)
    else:
        # Génération automatique initiale
        regenerate_synthetic_data(output_path=EVENTS_PATH, seed=42, n_apps=15, scenario_preset="mixed")
        st.session_state.source = SimulatedSource(pd.read_csv(EVENTS_PATH))

if "is_running" not in st.session_state:
    st.session_state.is_running = False

if "is_paused" not in st.session_state:
    st.session_state.is_paused = False

if "speed_factor" not in st.session_state:
    st.session_state.speed_factor = 25  # Événements ingérés par itération

if "view_mode" not in st.session_state:
    st.session_state.view_mode = "Cartes"

if "selected_app_key" not in st.session_state:
    st.session_state.selected_app_key = None

if "triage_filter" not in st.session_state:
    st.session_state.triage_filter = "Toutes"

if "show_live_feed" not in st.session_state:
    st.session_state.show_live_feed = True

if "recent_feed" not in st.session_state:
    st.session_state.recent_feed = []

if "regen_feedback" not in st.session_state:
    st.session_state.regen_feedback = None

monitor: LiveMonitor = st.session_state.monitor
source: EventSource = st.session_state.source

# ---------------------------------------------------------------------------
# Bandeau de sécurité permanent
# ---------------------------------------------------------------------------
st.markdown(render_security_banner(), unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Composant Dossier d'Application Partagé (Vue Cartes & Triage)
# ---------------------------------------------------------------------------
def render_app_dossier(app: AppState) -> None:
    """Affiche le dossier complet et explicable d'une application sélectionnée."""
    st.markdown(f"### Dossier : `{app.process_name}` <span style='font-size:0.9rem; color:#64748B;'>(PID {app.process_id})</span>", unsafe_allow_html=True)

    c_top1, c_top2 = st.columns([1, 1])
    with c_top1:
        st.markdown(f"**État actuel :** {get_state_badge_html(app.state)}", unsafe_allow_html=True)
        if app.is_whitelisted:
            st.caption("ℹ️ *Processus sur liste blanche d'infrastructure (sévérité atténuée)*")
    with c_top2:
        st.metric("Score d'anomalie", f"{app.score:.1f} / 100", delta=None if app.score < 50 else f"Pic: {app.peak_score:.1f}")

    # Phrase de synthèse
    synthesis = monitor.generate_synthesis_phrase(app)
    st.info(f"📋 **Synthèse d'analyse :** {synthesis}")

    # Tableau Actuel vs Habituel
    st.markdown("##### 📊 Comportement observé vs Profil habituel")
    comp_data = [
        {
            "Caractéristique": "Fichiers distincts modifiés",
            "Actuel": f"{int(app.current_metrics['files_modified'])}",
            "Habituel": f"{int(app.baseline_metrics['files_modified'])}",
            "Écart": f"{app.current_metrics['files_modified'] - app.baseline_metrics['files_modified']:+.0f}",
        },
        {
            "Caractéristique": "Volume d'écritures (ops)",
            "Actuel": f"{int(app.current_metrics['write_count'])}",
            "Habituel": f"{int(app.baseline_metrics['write_count'])}",
            "Écart": f"{app.current_metrics['write_count'] - app.baseline_metrics['write_count']:+.0f}",
        },
        {
            "Caractéristique": "Changements d'extension",
            "Actuel": f"{int(app.current_metrics['extension_change_count'])}",
            "Habituel": f"{int(app.baseline_metrics['extension_change_count'])}",
            "Écart": f"{app.current_metrics['extension_change_count'] - app.baseline_metrics['extension_change_count']:+.0f}",
        },
        {
            "Caractéristique": "Multiplicité des extensions",
            "Actuel": f"{int(app.current_metrics['unique_extensions'])}",
            "Habituel": f"{int(app.baseline_metrics['unique_extensions'])}",
            "Écart": f"{app.current_metrics['unique_extensions'] - app.baseline_metrics['unique_extensions']:+.0f}",
        },
        {
            "Caractéristique": "Cadence d'écriture (ops/s)",
            "Actuel": f"{app.current_metrics['write_rate']:.1f}",
            "Habituel": f"{app.baseline_metrics['write_rate']:.1f}",
            "Écart": f"{app.current_metrics['write_rate'] - app.baseline_metrics['write_rate']:+.1f}",
        },
    ]
    st.table(pd.DataFrame(comp_data))

    # Raisons explicables
    if app.reasons:
        st.markdown("##### 🔍 Signaux et raisons détectés")
        for r in app.reasons:
            st.markdown(f"- ⚠️ {r}")

    # Chronologie & Mini graphique de score
    if len(app.score_history) > 1:
        st.markdown("##### 📈 Évolution temporelle du score")
        hist_df = pd.DataFrame(app.score_history, columns=["Temps (s)", "Score"])
        fig_score = px.line(hist_df, x="Temps (s)", y="Score", range_y=[0, 105], height=200)
        fig_score.update_layout(get_plotly_layout_template())
        fig_score.add_hline(y=monitor.threshold_score * 100, line_dash="dash", line_color="#D97706", annotation_text="Seuil")
        st.plotly_chart(fig_score, use_container_width=True)

    # Événements récents de preuve
    if app.recent_evidence_events:
        with st.expander("🔎 Voir les derniers événements de preuve (journal brut)"):
            st.dataframe(pd.DataFrame(app.recent_evidence_events), use_container_width=True)

    # Recommandation d'investigation
    st.markdown("##### 🛡️ Recommandation de vérification")
    if app.state == "investigate":
        st.warning(
            "**Action conseillée pour l'analyste SOC :**\n"
            "1. Vérifier l'arborescence des répertoires récemment accédés par ce processus.\n"
            "2. Inspecter la signature numérique de l'exécutable et sa provenance.\n"
            "3. Contacter l'utilisateur pour confirmer une sauvegarde légitime ou une tâche planifiée.\n"
            "*Rappel : le système ne bloque ni n'interrompt aucun processus automatiquement.*"
        )
    elif app.state == "anomaly":
        st.info("Surveillance renforcée recommandée. Attendre la confirmation sur les prochaines fenêtres.")
    else:
        st.success("Activité nominale. Aucune action d'investigation requise.")


# ---------------------------------------------------------------------------
# BANDEAU SUPÉRIEUR DE CONTRÔLE ET STATISTIQUES
# ---------------------------------------------------------------------------
col_btn1, col_btn2, col_btn3, col_btn4, col_spd, col_view = st.columns([1, 1, 1, 1, 2, 2])

with col_btn1:
    if st.button("▶️ Activer", use_container_width=True, disabled=st.session_state.is_running and not st.session_state.is_paused):
        st.session_state.is_running = True
        st.session_state.is_paused = False
        st.rerun()

with col_btn2:
    if st.button("⏸ Pause", use_container_width=True, disabled=not st.session_state.is_running or st.session_state.is_paused):
        st.session_state.is_paused = True
        st.rerun()

with col_btn3:
    if st.button("⏹ Arrêter", use_container_width=True, disabled=not st.session_state.is_running and not st.session_state.is_paused):
        st.session_state.is_running = False
        st.session_state.is_paused = False
        st.rerun()

with col_btn4:
    if st.button("🔄 Réinitialiser", use_container_width=True):
        st.session_state.is_running = False
        st.session_state.is_paused = False
        source.reset()
        monitor.reset()
        st.session_state.recent_feed.clear()
        st.session_state.selected_app_key = None
        st.rerun()

with col_spd:
    st.session_state.speed_factor = st.slider(
        "Vitesse (événements / cycle)",
        min_value=5,
        max_value=100,
        value=st.session_state.speed_factor,
        step=5,
    )

with col_view:
    view_choice = st.radio(
        "Mode d'affichage :",
        ["Cartes", "Triage"],
        horizontal=True,
        index=0 if st.session_state.view_mode == "Cartes" else 1,
    )
    st.session_state.view_mode = view_choice

# Indicateur de statut
if st.session_state.is_running and not st.session_state.is_paused:
    status_html = '<span class="live-status-pill status-active">🟢 Surveillance active</span>'
elif st.session_state.is_paused:
    status_html = '<span class="live-status-pill status-paused">🟡 Surveillance en pause</span>'
else:
    status_html = '<span class="live-status-pill status-inactive">⚪ Surveillance inactive</span>'

# Compteurs globaux
total_ev = monitor.total_events_processed
all_apps = list(monitor.apps.values())
nb_apps = len(all_apps)
nb_anomaly = sum(1 for a in all_apps if a.state == "anomaly")
nb_investigate = sum(1 for a in all_apps if a.state == "investigate")
nb_normal = sum(1 for a in all_apps if a.state == "normal")
nb_pending = sum(1 for a in all_apps if a.state == "pending")

st.markdown(
    f"<div style='display:flex; justify-content:space-between; align-items:center; margin: 10px 0 16px 0;'>"
    f"<div><strong>Statut :</strong> {status_html} &nbsp;&nbsp;|&nbsp;&nbsp; "
    f"<strong>Modèle actif :</strong> {'Isolation Forest + Règles' if monitor.model else 'Moteur expert (règles calibrées)'}</div>"
    f"<div>Progression : {source.current_index()} / {source.total_events()} événements</div>"
    f"</div>",
    unsafe_allow_html=True,
)

kpi1, kpi2, kpi3, kpi4 = st.columns(4)
with kpi1:
    st.metric("Événements analysés", f"{total_ev:,}")
with kpi2:
    st.metric("Applications surveillées", f"{nb_apps}")
with kpi3:
    st.metric("Anormales (surveillées)", f"{nb_anomaly}", delta=None if nb_anomaly == 0 else "🟡")
with kpi4:
    st.metric("À investiguer", f"{nb_investigate}", delta=None if nb_investigate == 0 else "🔴 Priorité")

st.markdown("<hr style='margin:12px 0; border:0; border-top:1px solid #E2E8F0;'/>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# EXÉCUTION DU CYCLE DE SURVEILLANCE SI ACTIF
# ---------------------------------------------------------------------------
if st.session_state.is_running and not st.session_state.is_paused:
    if not source.is_finished():
        batch = source.next_batch(st.session_state.speed_factor)
        if not batch.empty:
            monitor.ingest_events(batch)
            for _, r in batch.iterrows():
                st.session_state.recent_feed.append({
                    "timestamp": str(r.get("timestamp", ""))[-12:-4],
                    "process": str(r.get("process_name", "")),
                    "pid": int(r.get("process_id", 0)),
                    "type": str(r.get("event_type", "")),
                    "write_ops": int(r.get("write_ops", 0)),
                    "ext_change": f"{r.get('extension_before','')} ➔ {r.get('extension_after','')}",
                })
            if len(st.session_state.recent_feed) > 50:
                st.session_state.recent_feed = st.session_state.recent_feed[-50:]
    else:
        st.session_state.is_running = False
        st.session_state.is_paused = False
        st.toast("Flux d'événements terminé !", icon="🏁")


# Tri des applications : À investiguer d'abord, puis Anormale, puis par score décroissant
def _sort_apps(apps: List[AppState]) -> List[AppState]:
    state_rank = {"investigate": 0, "anomaly": 1, "pending": 2, "normal": 3}
    return sorted(apps, key=lambda a: (state_rank.get(a.state, 4), -a.score))


sorted_apps = _sort_apps(all_apps)

# Sélection par défaut : la plus suspecte
if (not st.session_state.selected_app_key or st.session_state.selected_app_key not in monitor.apps) and sorted_apps:
    st.session_state.selected_app_key = sorted_apps[0].app_key


# ---------------------------------------------------------------------------
# VUE 1 : GRILLE DE CARTES
# ---------------------------------------------------------------------------
if st.session_state.view_mode == "Cartes":
    st.markdown("#### 🗂️ Vue en Grille d'Applications")

    if not sorted_apps:
        st.info("⚪ Aucune application active dans le flux pour l'instant. Cliquez sur **Activer** pour démarrer le flux.")
    else:
        cols = st.columns(3)
        for idx, app in enumerate(sorted_apps):
            with cols[idx % 3]:
                badge_html = get_state_badge_html(app.state)
                score_color = "#DC2626" if app.score >= 70 else ("#D97706" if app.score >= 50 else "#2563EB")
                wl_mention = " · 🛡️ *Liste blanche*" if app.is_whitelisted else ""

                st.markdown(
                    f"""
                    <div class="rbd-card">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <strong>{app.process_name}</strong>
                            {badge_html}
                        </div>
                        <div style="font-size:0.8rem; color:#64748B; margin-top:4px;">
                            PID {app.process_id}{wl_mention}
                        </div>
                        <div style="margin-top:10px; font-size:0.85rem;">
                            Score : <strong>{app.score:.1f}%</strong>
                            <div class="score-track">
                                <div class="score-fill" style="width:{min(100, int(app.score))}%; background-color:{score_color};"></div>
                            </div>
                        </div>
                        <div style="font-size:0.75rem; color:#94A3B8; margin-top:8px;">
                            Dernière activité : {app.last_event_text or '—'}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                if st.button(f"🔍 Ouvrir le dossier ##{app.app_key}", key=f"btn_card_{app.app_key}"):
                    st.session_state.selected_app_key = app.app_key
                    st.rerun()

        st.markdown("<hr style='margin:18px 0; border:0; border-top:1px solid #E2E8F0;'/>", unsafe_allow_html=True)

        # Panneau de dossier si une application est sélectionnée
        if st.session_state.selected_app_key and st.session_state.selected_app_key in monitor.apps:
            selected_app = monitor.apps[st.session_state.selected_app_key]
            render_app_dossier(selected_app)


# ---------------------------------------------------------------------------
# VUE 2 : TRIAGE (FILE D'ATTENTE & DOSSIER)
# ---------------------------------------------------------------------------
elif st.session_state.view_mode == "Triage":
    st.markdown("#### 📋 Vue Triage (File d'attente & Dossier d'investigation)")

    col_triage_left, col_triage_right = st.columns([1, 2])

    with col_triage_left:
        st.markdown("##### 📥 File de priorisation")
        t_filter = st.selectbox(
            "Filtrer par statut :",
            ["Toutes", "À examiner (anormale / à investiguer)", "Normales"],
            index=0 if st.session_state.triage_filter == "Toutes" else (1 if "examiner" in st.session_state.triage_filter else 2),
            key="select_triage_filter",
        )
        st.session_state.triage_filter = t_filter

        # Application du filtre
        if "examiner" in t_filter:
            filtered_apps = [a for a in sorted_apps if a.state in ("anomaly", "investigate")]
        elif "Normales" in t_filter:
            filtered_apps = [a for a in sorted_apps if a.state in ("normal", "pending")]
        else:
            filtered_apps = sorted_apps

        if not filtered_apps:
            st.info("Aucune application ne correspond au filtre sélectionné.")
        else:
            for app in filtered_apps:
                is_selected = app.app_key == st.session_state.selected_app_key
                border_color = "#2563EB" if is_selected else "#E2E8F0"
                bg_color = "#EFF6FF" if is_selected else "#FFFFFF"
                badge = get_state_badge_html(app.state)

                st.markdown(
                    f"""
                    <div style="background:{bg_color}; border:1px solid {border_color}; border-radius:8px; padding:10px; margin-bottom:8px;">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <strong>{app.process_name}</strong>
                            {badge}
                        </div>
                        <div style="font-size:0.8rem; color:#64748B;">
                            PID {app.process_id} · Score : <strong>{app.score:.1f}%</strong>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                if st.button("Sélectionner", key=f"sel_{app.app_key}", use_container_width=True):
                    st.session_state.selected_app_key = app.app_key
                    st.rerun()

    with col_triage_right:
        if st.session_state.selected_app_key and st.session_state.selected_app_key in monitor.apps:
            selected_app = monitor.apps[st.session_state.selected_app_key]
            render_app_dossier(selected_app)
        else:
            st.info("Sélectionnez une application dans la file de gauche pour afficher son dossier complet.")


# ---------------------------------------------------------------------------
# BAS DE PAGE : FLUX D'ÉVÉNEMENTS & JOURNAL DES CHANGEMENTS D'ÉTAT
# ---------------------------------------------------------------------------
st.markdown("<hr style='margin:24px 0 16px 0; border:0; border-top:1px solid #E2E8F0;'/>", unsafe_allow_html=True)

col_bot1, col_bot2 = st.columns([1, 1])

with col_bot1:
    with st.expander("📡 Flux d'événements en direct (50 derniers)", expanded=True):
        if st.session_state.recent_feed:
            st.dataframe(pd.DataFrame(st.session_state.recent_feed), use_container_width=True, height=220)
        else:
            st.caption("Aucun événement dans le flux actif.")
        if st.button("🗑️ Vider l'affichage du flux"):
            st.session_state.recent_feed.clear()
            st.rerun()

with col_bot2:
    with st.expander("📜 Journal des transitions d'états", expanded=True):
        if monitor.transition_log:
            trans_df = pd.DataFrame(monitor.transition_log)
            st.dataframe(trans_df, use_container_width=True, height=220)
            csv_log = trans_df.to_csv(index=False).encode("utf-8")
            st.download_button("📥 Exporter le journal (CSV)", csv_log, "transition_log.csv", "text/csv")
        else:
            st.caption("Aucun changement d'état enregistré pour le moment.")


# ---------------------------------------------------------------------------
# PANNEAU LATÉRAL D'OPTIONS (SIDEBAR)
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### ⚙️ Panneau d'options & Simulation")

    # Avertissement si analyse en cours
    is_active = st.session_state.is_running
    if is_active:
        st.warning("⚠️ Certaines options sont verrouillées pendant que la surveillance est active pour garantir la cohérence.")

    # A. RÉGÉNÉRATION DES DONNÉES
    st.markdown("#### A · Régénération des données")
    with st.form("regen_form"):
        st.markdown("<small>Génère un nouveau fichier <code>events.csv</code> synthétique avec sauvegarde horodatée.</small>", unsafe_allow_html=True)
        r_preset = st.selectbox(
            "Scénario de simulation :",
            options=list(SCENARIO_PROFILES.keys()),
            format_func=lambda k: f"{k} : {SCENARIO_PROFILES[k]['description']}",
            disabled=is_active,
        )
        r_seed = st.number_input("Graine aléatoire (seed)", value=42, step=1, disabled=is_active)
        r_apps = st.slider("Nombre d'applications", min_value=5, max_value=30, value=15, disabled=is_active)
        confirm_regen = st.checkbox("Confirmer le remplacement d'events.csv", value=False, disabled=is_active)

        submitted_regen = st.form_submit_button("🔄 Régénérer les données", disabled=is_active or not confirm_regen)
        if submitted_regen:
            st.session_state.is_running = False
            st.session_state.is_paused = False
            out_file, summary = regenerate_synthetic_data(
                output_path=EVENTS_PATH,
                seed=int(r_seed),
                n_apps=int(r_apps),
                scenario_preset=r_preset,
            )
            # Recharger la source et réinitialiser
            new_df = pd.read_csv(out_file)
            st.session_state.source = SimulatedSource(new_df)
            monitor.reset()
            st.session_state.recent_feed.clear()
            st.session_state.regen_feedback = summary
            st.success("✅ Données synthétiques régénérées avec succès !")

    if st.session_state.regen_feedback:
        st.caption(
            f"**Dernière régénération :** Seed={st.session_state.regen_feedback['seed']} | "
            f"Événements={st.session_state.regen_feedback['total_events']} | "
            f"Apps={st.session_state.regen_feedback['n_apps']}"
        )
        if st.session_state.regen_feedback.get("backup_path"):
            st.caption(f"Backup : `{Path(st.session_state.regen_feedback['backup_path']).name}`")

    # B. REJEU ET POSITION DU FLUX
    st.markdown("---")
    st.markdown("#### B · Rejeu du flux")
    if st.button("⏮ Rejouer depuis le début", disabled=is_active):
        source.reset()
        monitor.reset()
        st.session_state.recent_feed.clear()
        st.rerun()

    # C. MODÈLE & SEUILS CALIBRÉS
    st.markdown("---")
    st.markdown("#### C · Seuils et Règles d'Anomalie")
    calibrated_val = 0.55
    new_thresh = st.slider(
        "Seuil d'anomalie :",
        min_value=0.20,
        max_value=0.90,
        value=float(monitor.threshold_score),
        step=0.05,
    )
    if not np.isclose(new_thresh, calibrated_val):
        st.caption(f"⚠️ *Seuil modifié ({new_thresh:.2f}) — Valeur calibrée par défaut : {calibrated_val:.2f}*")
        if st.button("Rétablir valeur calibrée"):
            monitor.threshold_score = calibrated_val
            st.rerun()
    else:
        st.caption(f"✅ Seuil calibré conforme ({calibrated_val:.2f})")
    monitor.threshold_score = new_thresh

    monitor.consecutive_windows_to_investigate = st.number_input(
        "Fenêtres anormales consécutives pour 🔴 :",
        min_value=1,
        max_value=5,
        value=monitor.consecutive_windows_to_investigate,
    )

    monitor.quiet_windows_hysteresis = st.number_input(
        "Fenêtres de retour au calme (hystérésis) :",
        min_value=1,
        max_value=10,
        value=monitor.quiet_windows_hysteresis,
    )

    # D. EXPORT DU RAPPORT
    st.markdown("---")
    st.markdown("#### D · Export d'application")
    if st.session_state.selected_app_key and st.session_state.selected_app_key in monitor.apps:
        app_exp = monitor.apps[st.session_state.selected_app_key]
        report_data = {
            "application": app_exp.process_name,
            "pid": app_exp.process_id,
            "state": app_exp.state,
            "score": app_exp.score,
            "synthesis": monitor.generate_synthesis_phrase(app_exp),
            "reasons": app_exp.reasons,
            "current_metrics": app_exp.current_metrics,
            "baseline_metrics": app_exp.baseline_metrics,
            "recent_evidence": app_exp.recent_evidence_events,
        }
        st.download_button(
            "📥 Exporter le dossier sélectionné (JSON)",
            json.dumps(report_data, indent=2, ensure_ascii=False).encode("utf-8"),
            f"report_{app_exp.process_name}_{app_exp.process_id}.json",
            "application/json",
            use_container_width=True,
        )


# ---------------------------------------------------------------------------
# AUTO-RAFRAÎCHISSEMENT SI SURVEILLANCE ACTIVE
# ---------------------------------------------------------------------------
if st.session_state.is_running and not st.session_state.is_paused:
    time.sleep(0.4)
    st.rerun()
