# Check-list finale — Reproductibilité et Sécurité

## Usage : cochez chaque point avant la présentation à l'enseignant.

---

## A. Sécurité — Actions interdites ✅

- [ ] Aucun ransomware créé, simulé ou exécuté
- [ ] Aucun fichier réel chiffré, modifié ou supprimé
- [ ] Aucune action automatique déclenchée par le système
- [ ] Le système fonctionne en lecture seule sur les journaux synthétiques
- [ ] Aucune alerte n'est présentée comme une preuve d'attaque confirmée
- [ ] Le bandeau "Données synthétiques de démonstration" est visible dans le dashboard

---

## B. Reproductibilité — Depuis un poste vierge ✅

```powershell
# Cloner et installer
git clone <url>
cd ransomware-behavior-detection
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Générer les données (graine fixe)
python src/data_generator.py --config configs/scenarios.yaml --output data/events.csv --seed 42

# Entraîner et évaluer
python src/train_and_evaluate.py

# Lancer tous les tests
python -m pytest tests/ -v

# Lancer le dashboard
streamlit run app.py
```

- [ ] L'installation depuis zéro fonctionne en moins de 10 minutes
- [ ] `python src/data_generator.py ... --seed 42` produit le même `events.csv`
- [ ] `python src/train_and_evaluate.py` se termine sans erreur
- [ ] `pytest tests/ -v` affiche **69 passed** (51 + 18 e2e)
- [ ] `streamlit run app.py` ouvre le dashboard à http://localhost:8501

---

## C. Intégrité ML ✅

- [ ] Découpage par scénario entier (pas par fenêtre ou par ligne)
- [ ] Scaler ajusté uniquement sur les données d'entraînement
- [ ] Seuil calibré uniquement sur la validation
- [ ] Jeu de test évalué une seule fois (pas de réglage post-test)
- [ ] Graine fixe documentée (seed=42) dans tous les modules
- [ ] Aucun scénario commun entre train et test (vérifié par test unitaire)

---

## D. Honnêteté des résultats ✅

- [ ] Tous les chiffres du rapport proviennent de `reports/evaluation_results.json`
- [ ] Aucun chiffre inventé ou arrondi manuellement
- [ ] Les limites (données synthétiques, petit jeu de test, fenêtre fixe) sont explicites
- [ ] Les perspectives (Sysmon, jeux publics, LSTM) sont clairement marquées "non implémentées"
- [ ] Le rapport mentionne les intervalles de confiance larges (n=69 fenêtres de test)

---

## E. Fichiers attendus ✅

| Fichier | Présent ? |
|---------|:---------:|
| `README.md` | [ ] |
| `requirements.txt` | [ ] |
| `configs/scenarios.yaml` | [ ] |
| `data/events.csv` | [ ] |
| `data/windows.csv` | [ ] |
| `models/isolation_forest.joblib` | [ ] |
| `models/random_forest.joblib` | [ ] |
| `reports/evaluation_results.json` | [ ] |
| `reports/evaluation_report.md` | [ ] |
| `docs/rapport_technique.md` | [ ] |
| `docs/plan_presentation.md` | [ ] |
| `src/alert_engine.py` | [ ] |
| `app.py` | [ ] |
| `tests/test_end_to_end.py` | [ ] |

---

## F. Tests — Résultats attendus ✅

```
tests/test_alerts.py      28 passed
tests/test_data.py         8 passed
tests/test_detection.py    7 passed
tests/test_features.py     8 passed
tests/test_end_to_end.py  18 passed
─────────────────────────────────────
TOTAL                     69 passed
```

- [ ] `pytest tests/ -v` → **69 passed, 0 failed, 0 error**

---

## G. Dashboard — Vérification visuelle ✅

- [ ] Section 1 : KPIs affichés, graphiques chargés
- [ ] Section 3 : au moins une alerte "anormal" ou "à investiguer" visible
- [ ] Section 3 : les raisons d'une alerte correspondent aux features réellement élevées
- [ ] Section 6 : métriques IF et RF affichées (nécessite `evaluation_results.json`)
- [ ] Section 7 : tous les fichiers indiqués comme présents (✅)

---

## H. Dépannage rapide ✅

| Symptôme | Action |
|----------|--------|
| `DLL load failed` | `Get-ChildItem .\venv -Recurse \| Unblock-File` (admin) |
| Dashboard vide | Régénérer depuis Section 7 du dashboard |
| Section 6 vide | `python src/train_and_evaluate.py` |
| Port occupé | `streamlit run app.py --server.port 8502` |
| Import error | Vérifier que le venv est activé |

---

*Check-list validée = le projet est prêt pour la présentation.*
