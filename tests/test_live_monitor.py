"""Tests de la machine à états et de l'analyse en direct (LiveMonitor)."""

from __future__ import annotations

import pandas as pd
import pytest

from src.live_monitor import LiveMonitor, AppState


def test_initial_state_pending():
    monitor = LiveMonitor()
    assert monitor.total_events_processed == 0
    assert len(monitor.apps) == 0


def test_transition_to_normal():
    monitor = LiveMonitor()
    events = pd.DataFrame([
        {
            "timestamp": "2026-10-26T08:00:00Z",
            "process_name": "notepad.exe",
            "process_id": 1024,
            "event_type": "file_write",
            "write_ops": 2,
            "extension_before": ".txt",
            "extension_after": ".txt",
        }
    ])
    monitor.ingest_events(events)
    app = monitor.apps["notepad.exe:1024"]
    assert app.state == "normal"
    assert app.score < 50


def test_transition_to_investigate_on_severe_ransomware_behavior():
    monitor = LiveMonitor(threshold_score=0.40)
    # Simuler 60 écritures avec renommage d'extension suspecte
    events = []
    for i in range(40):
        events.append({
            "timestamp": f"2026-10-26T08:00:{i:02d}Z",
            "process_name": "malware_sim.exe",
            "process_id": 9999,
            "event_type": "file_rename",
            "write_ops": 15,
            "extension_before": ".docx",
            "extension_after": ".locked",
        })
    df = pd.DataFrame(events)
    monitor.ingest_events(df)

    app = monitor.apps["malware_sim.exe:9999"]
    assert app.state == "investigate"
    assert app.score >= 50
    assert len(app.reasons) > 0
    phrase = monitor.generate_synthesis_phrase(app)
    assert "malware_sim.exe" in phrase
    assert "extension" in phrase or "modifie" in phrase


def test_hysteresis_return_to_normal():
    monitor = LiveMonitor(quiet_windows_hysteresis=2)
    app = AppState(
        app_key="test.exe:1234",
        process_name="test.exe",
        process_id=1234,
        state="anomaly",
        score=75.0,
    )
    monitor.apps["test.exe:1234"] = app

    # Deux fenêtres calmes consécutives
    now = pd.to_datetime("2026-10-26T08:05:00Z", utc=True)
    monitor._update_state_machine(app, raw_score=0.1, reasons=[], current_time=now)
    assert app.state == "anomaly"  # Hystérésis en cours

    monitor._update_state_machine(app, raw_score=0.1, reasons=[], current_time=now + pd.Timedelta(seconds=10))
    assert app.state == "normal"  # Seuil d'hystérésis atteint


def test_whitelisted_process_attenuation():
    monitor = LiveMonitor(whitelist={"svchost.exe"})
    events = pd.DataFrame([
        {
            "timestamp": "2026-10-26T08:00:00Z",
            "process_name": "svchost.exe",
            "process_id": 400,
            "event_type": "file_write",
            "write_ops": 50,
            "extension_before": ".log",
            "extension_after": ".log",
        }
    ])
    monitor.ingest_events(events)
    app = monitor.apps["svchost.exe:400"]
    assert app.is_whitelisted is True
    assert app.score <= 50.0  # Atténué par la liste blanche
